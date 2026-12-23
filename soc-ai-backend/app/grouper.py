from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch

from .alertbert_model import (
    AlertBERTModel,
    AlertVocabulary,
    cluster_alert_embeddings,
    hash_host_bucket,
    load_alertbert_checkpoint,
)
from .models import CanonicalAlert
from .semantic_tokens import map_canonical_alert_to_token


@dataclass
class AlertGroup:
    incident_id: str
    alerts: list[CanonicalAlert]
    anchor: CanonicalAlert
    host: str
    source_ip: str
    first_seen: str
    last_seen: str
    grouping_method: str


def _deterministic_incident_id(host: str, source_ip: str, extra: str = "") -> str:
    raw = f"{host}|{source_ip}|{extra}" if extra else f"{host}|{source_ip}"
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8].upper()
    return f"INC-{digest}"


def only_seen_members(
    existing_incidents: list[dict[str, Any]], seen_finding_ids: set[str]
) -> list[dict[str, Any]]:
    """
    Existing incidents with `memberFindingIds` limited to the findings read in this run.
    Overlap must not drop just because older members fell outside the read limit. Incidents
    with no member left are omitted: this run says nothing about them.
    """
    out: list[dict[str, Any]] = []
    for inc in existing_incidents:
        seen = [m for m in inc.get("memberFindingIds") or [] if m in seen_finding_ids]
        if seen:
            out.append({**inc, "memberFindingIds": seen})
    return out


def free_incident_id(default_id: str, first_member_id: str, taken_ids: set[str]) -> str:
    """Avoids overwriting an unrelated older incident that has the same (host, sourceIp) id."""
    if default_id not in taken_ids:
        return default_id
    return _deterministic_incident_id(default_id, first_member_id)


def with_older_members(
    group: AlertGroup, stored: dict[str, Any], seen_finding_ids: set[str]
) -> tuple[list[str], str]:
    """Member ids and first-seen time including stored members older than the read limit."""
    older = [m for m in stored.get("memberFindingIds") or [] if m not in seen_finding_ids]
    first_seen = group.first_seen
    if older and stored.get("firstSeen"):
        first_seen = min(first_seen, str(stored["firstSeen"]))
    return older + [a.alertId for a in group.alerts], first_seen


def stored_anchor(
    anchor: CanonicalAlert, stored: dict[str, Any], seen_finding_ids: set[str]
) -> CanonicalAlert | None:
    """The stored anchor if it is older than the read limit; moving it would open a second case."""
    anchor_id = str(stored.get("anchorFindingId") or "")
    if not anchor_id or anchor_id in seen_finding_ids:
        return None
    return anchor.model_copy(
        update={"alertId": anchor_id, "sourceIndex": str(stored["anchorFindingIndex"])}
    )


def find_overlapping_incidents(
    member_finding_ids: list[str],
    existing_incidents: list[dict[str, Any]],
    jaccard_threshold: float = 0.50,
    claimed_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Returns all non-merged, unclaimed existing incidents overlapping `member_finding_ids`
    via Jaccard >= threshold, anchor hit, OR containment >= 0.50 (of the old incident).
    Sorted deterministically by highest (score, jaccard), then lexicographically smallest id.
    """
    if not existing_incidents:
        return []
    new_set = set(member_finding_ids)
    matches: list[tuple[float, float, str, dict[str, Any]]] = []

    for inc in existing_incidents:
        if inc.get("mergedInto"):
            continue
        inc_id = str(inc.get("id") or "")
        if not inc_id or (claimed_ids and inc_id in claimed_ids):
            continue
        old_members = set(inc.get("memberFindingIds") or [])
        old_anchor = str(inc.get("anchorFindingId") or "")
        anchor_hit = bool(old_anchor and old_anchor in new_set)

        if old_members:
            inter_len = len(new_set & old_members)
            union_len = len(new_set | old_members)
            jaccard = inter_len / union_len if union_len > 0 else 0.0
            containment = inter_len / len(old_members)
        else:
            jaccard = 0.0
            containment = 0.0

        if jaccard >= jaccard_threshold or anchor_hit or containment >= 0.50:
            score = jaccard + (0.25 if anchor_hit else 0.0)
            matches.append((score, jaccard, inc_id, inc))

    matches.sort(key=lambda item: (-item[0], -item[1], item[2]))
    return [item[3] for item in matches]


def resolve_stable_incident_id(
    member_finding_ids: list[str],
    default_id: str,
    existing_incidents: list[dict[str, Any]],
    jaccard_threshold: float = 0.50,
    claimed_ids: set[str] | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """
    Preserves incident ID across re-grouping when Jaccard overlap >= jaccard_threshold
    OR when the new group contains an existing incident's anchorFindingId.
    Skips already-merged incidents (`mergedInto` set).
    Prevents analyst decision/case continuity loss when new alerts arrive or models update.
    """
    if not existing_incidents:
        return default_id, None
    new_set = set(member_finding_ids)
    best_match: dict[str, Any] | None = None
    best_score = -1.0
    best_jaccard = -1.0

    for inc in existing_incidents:
        if inc.get("mergedInto"):
            continue
        inc_id = str(inc.get("id") or "")
        if not inc_id or (claimed_ids and inc_id in claimed_ids):
            continue
        old_members = set(inc.get("memberFindingIds") or [])
        old_anchor = str(inc.get("anchorFindingId") or "")
        anchor_hit = bool(old_anchor and old_anchor in new_set)

        if old_members:
            union_len = len(new_set | old_members)
            jaccard = len(new_set & old_members) / union_len if union_len > 0 else 0.0
        else:
            jaccard = 0.0

        if jaccard >= jaccard_threshold or anchor_hit:
            # Prefer higher (score, jaccard); exact ties break deterministically
            # by lexicographically smallest incident_id.
            score = jaccard + (0.25 if anchor_hit else 0.0)
            cand_is_better = (
                best_match is None
                or score > best_score + 1e-12
                or (
                    abs(score - best_score) <= 1e-12
                    and (
                        jaccard > best_jaccard + 1e-12
                        or (
                            abs(jaccard - best_jaccard) <= 1e-12
                            and inc_id < str(best_match["id"])
                        )
                    )
                )
            )
            if cand_is_better:
                best_score = score
                best_jaccard = jaccard
                best_match = inc

    if best_match is not None:
        return str(best_match["id"]), best_match
    return default_id, None


BENIGN_LIKE_TOKENS = {
    "wazuh:mail_activity",
    "suricata:tls_traffic",
    "wazuh:cron_job",
    "wazuh:av_activity",
    "suricata:policy_noise",
}

ATTACK_LIKE_TOKENS = {
    "wazuh:ssh_auth_fail",
    "wazuh:ssh_auth_success",
    "wazuh:web_dir_scan",
    "wazuh:web_upload_exec",
    "wazuh:web_404_scan",
    "wazuh:web_attack",
    "wazuh:priv_esc",
    "wazuh:reverse_shell",
    "suricata:ssh_scan",
    "suricata:web_shell",
    "suricata:web_attack",
    "suricata:malware_exploit",
}


def detect_mixed_cluster(alerts: list[CanonicalAlert]) -> tuple[bool, str | None]:
    """
    Safety net flagging potentially impure clusters so both the plugin UI and
    Wazuh Case comment warn the analyst before trusting automated summaries.
    """
    tokens = {map_canonical_alert_to_token(a) for a in alerts}
    if len(tokens) >= 4:
        return (
            True,
            f"Kümede {len(tokens)} farklı alarm tipi bir arada",
        )
    has_benign_like = bool(tokens & BENIGN_LIKE_TOKENS)
    has_attack_like = bool(tokens & ATTACK_LIKE_TOKENS)
    if has_benign_like and has_attack_like:
        return (
            True,
            "Saldırı ve normal-benzeri alarm tipleri aynı kümede",
        )
    return False, None


def _pick_anchor(alerts: list[CanonicalAlert]) -> CanonicalAlert:
    """Selects highest-severity alert, tie-breaking on earliest timestamp."""
    return sorted(
        alerts,
        key=lambda a: (-a.severityScore, a.timestamp, a.alertId),
    )[0]


def _parse_ts_sec(ts: str) -> float:
    try:
        return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def group_alerts_baseline(alerts: list[CanonicalAlert]) -> list[AlertGroup]:
    """Baseline entity correlation grouper (kept for comparison & fallback)."""
    buckets: dict[tuple[str, str], list[CanonicalAlert]] = {}
    for alert in alerts:
        key = (alert.host, alert.sourceIp)
        buckets.setdefault(key, []).append(alert)

    groups: list[AlertGroup] = []
    for (host, source_ip), items in buckets.items():
        items_sorted = sorted(items, key=lambda a: a.timestamp)
        anchor = _pick_anchor(items_sorted)
        groups.append(
            AlertGroup(
                incident_id=_deterministic_incident_id(host, source_ip),
                alerts=items_sorted,
                anchor=anchor,
                host=host,
                source_ip=source_ip,
                first_seen=items_sorted[0].timestamp,
                last_seen=items_sorted[-1].timestamp,
                grouping_method="Entity Korelasyonu (baseline)",
            )
        )

    groups.sort(key=lambda g: (-g.anchor.severityScore, -len(g.alerts), g.incident_id))
    return groups


# Chosen on the six AIT-ADS training scenarios only; see ml/LIVE_GROUPING_RESULTS.md.
CONTEXT_RADIUS = 32
SMOOTH_RADIUS = 3
LIVE_TIME_WEIGHT = 0.16
LIVE_DISTANCE_THRESHOLD = 0.08
MAX_GAP_SEC = 1800.0
SAME_SOURCE_GAP_SEC = 120.0


def join_continued_repetition(
    labels: np.ndarray, tokens: list[str], timestamps: np.ndarray
) -> np.ndarray:
    """
    Average linkage cuts a slow, steady repetition (one failure every few minutes) by its total
    length. Joins neighboring clusters that hold one and the same alert type without a long pause.
    """
    out = labels.copy()
    order = sorted(set(labels.tolist()), key=lambda c: timestamps[labels == c].min())
    for prev, cur in zip(order, order[1:]):
        a, b = labels == prev, labels == cur
        kinds = {tokens[i] for i in np.flatnonzero(a | b)}
        if len(kinds) == 1 and timestamps[b].min() - timestamps[a].max() <= MAX_GAP_SEC:
            out[out == cur] = out[a][0]
    return out


def join_same_source_activity(
    labels: np.ndarray, timestamps: np.ndarray, gap_sec: float = SAME_SOURCE_GAP_SEC
) -> np.ndarray:
    """
    For alerts of one host and one known source IP: joins clusters that overlap or follow each
    other without a pause. An attacker switching tools (dirb, then wpscan a second later) changes
    the alert types, so the embeddings alone cut one attack in two.
    """
    out = labels.copy()
    order = sorted(set(labels.tolist()), key=lambda c: timestamps[labels == c].min())
    current, end = order[0], timestamps[labels == order[0]].max()
    for c in order[1:]:
        times = timestamps[labels == c]
        if times.min() - end <= gap_sec:
            out[labels == c] = current
            end = max(end, times.max())
        else:
            current, end = c, times.max()
    return out


class AlertBERTGrouper:
    """Loads trained AlertBERT checkpoint and clusters live Wazuh 5.0 alerts."""

    def __init__(self, model_dir: str | Path) -> None:
        self.model_dir = Path(model_dir)
        self.model: AlertBERTModel | None = None
        self.vocab: AlertVocabulary | None = None
        self.clustering_params: dict[str, float] = {}
        self.eval_report: dict[str, Any] | None = None
        self.load()

    def load(self) -> bool:
        model_path = self.model_dir / "alertbert_model.pt"
        vocab_path = self.model_dir / "alertbert_vocab.json"
        if not model_path.is_file() or not vocab_path.is_file():
            self.model = None
            self.vocab = None
            return False
        self.model, self.vocab, self.clustering_params = load_alertbert_checkpoint(
            self.model_dir
        )
        report_path = self.model_dir / "alertbert_eval_report.json"
        if report_path.is_file():
            self.eval_report = json.loads(report_path.read_text(encoding="utf-8"))
        return True

    @property
    def loaded(self) -> bool:
        return self.model is not None and self.vocab is not None

    def _encode_centered(
        self, token_ids: np.ndarray, timestamps: np.ndarray, host: str
    ) -> np.ndarray:
        """
        Embeds every alert from the window centered on it, then averages near neighbors.
        Fixed blocks made an alert's embedding depend on where the block happened to start, so
        the same activity could land in different groups on the next run.
        """
        assert self.model is not None
        n, r = len(token_ids), CONTEXT_RADIUS
        pos = np.arange(n)[:, None] + np.arange(-r, r + 1)[None, :]
        valid = (pos >= 0) & (pos < n)
        pos = np.clip(pos, 0, n - 1)
        window_tokens = np.where(valid, token_ids[pos], 0)
        # Only time differences matter to RoPE; the offset keeps them inside its trained range.
        rel = np.clip(timestamps[pos] - timestamps[:, None] + 8192.0, 0.0, 16384.0) * valid
        window_hosts = np.where(valid, hash_host_bucket(host), 0)
        parts: list[np.ndarray] = []
        for s in range(0, n, 512):
            with torch.no_grad():
                hidden = self.model._hidden(
                    torch.from_numpy(window_tokens[s : s + 512]),
                    torch.from_numpy(rel[s : s + 512].astype(np.float32)),
                    torch.from_numpy(window_hosts[s : s + 512].astype(np.int64)),
                )[:, r]
            parts.append(torch.nn.functional.normalize(hidden, dim=-1).numpy())
        emb = np.vstack(parts).astype(np.float64)
        cum = np.vstack([np.zeros((1, emb.shape[1])), np.cumsum(emb, axis=0)])
        lo = np.maximum(0, np.arange(n) - SMOOTH_RADIUS)
        hi = np.minimum(n, np.arange(n) + SMOOTH_RADIUS + 1)
        smooth = cum[hi] - cum[lo]
        norm = np.linalg.norm(smooth, axis=1, keepdims=True)
        return (smooth / np.maximum(norm, 1e-9)).astype(np.float32)

    def group(self, alerts: list[CanonicalAlert]) -> list[AlertGroup]:
        if not alerts:
            return []
        if not self.loaded:
            return group_alerts_baseline(alerts)

        assert self.model is not None and self.vocab is not None
        items = sorted(alerts, key=lambda a: (a.timestamp, a.alertId))
        tokens = [map_canonical_alert_to_token(a) for a in items]
        timestamps = np.array([_parse_ts_sec(a.timestamp) for a in items], dtype=np.float64)
        # In live SOC streams, group per (host, sourceIp) context when alerts share
        # well-formed entity metadata so different attackers on the same host are
        # cleanly separated while AlertBERT clusters semantic sequences inside each.
        entity_buckets: dict[tuple[str, str], list[int]] = {}
        for idx, a in enumerate(items):
            entity_buckets.setdefault((a.host, a.sourceIp), []).append(idx)

        token_ids = np.array([self.vocab.encode(t) for t in tokens], dtype=np.int64)
        groups: list[AlertGroup] = []
        for (host, source_ip), idxs in entity_buckets.items():
            sub_items = [items[i] for i in idxs]
            if len(idxs) == 1:
                labels = np.array([0], dtype=np.int32)
            else:
                labels = cluster_alert_embeddings(
                    embeddings=self._encode_centered(token_ids[idxs], timestamps[idxs], host),
                    timestamps=timestamps[idxs],
                    hosts=[host] * len(idxs),
                    distance_threshold=LIVE_DISTANCE_THRESHOLD,
                    w_emb=1.0 - LIVE_TIME_WEIGHT,
                    w_time=LIVE_TIME_WEIGHT,
                    w_host=0.0,
                    max_time_gap_sec=MAX_GAP_SEC,
                )
                labels = join_continued_repetition(
                    labels, [tokens[i] for i in idxs], timestamps[idxs]
                )
                if source_ip not in ("", "unknown"):
                    labels = join_same_source_activity(labels, timestamps[idxs])

            by_cluster: dict[int, list[CanonicalAlert]] = {}
            for pos, cid in enumerate(labels):
                by_cluster.setdefault(int(cid), []).append(sub_items[pos])

            for cid, c_items in by_cluster.items():
                c_items.sort(key=lambda a: a.timestamp)
                anchor = _pick_anchor(c_items)
                # Keep deterministic ID matching entity when entity produces 1 cluster
                extra = "" if len(by_cluster) == 1 else f"c{cid}"
                groups.append(
                    AlertGroup(
                        incident_id=_deterministic_incident_id(host, source_ip, extra=extra),
                        alerts=c_items,
                        anchor=anchor,
                        host=host,
                        source_ip=source_ip,
                        first_seen=c_items[0].timestamp,
                        last_seen=c_items[-1].timestamp,
                        grouping_method="AlertBERT (RoPE MLM + Agglomerative Clustering)",
                    )
                )

        groups.sort(
            key=lambda g: (-g.anchor.severityScore, -len(g.alerts), g.incident_id)
        )
        return groups


_active_grouper: AlertBERTGrouper | None = None


def get_alertbert_grouper(model_dir: str | Path) -> AlertBERTGrouper:
    global _active_grouper
    if _active_grouper is None:
        _active_grouper = AlertBERTGrouper(model_dir)
    return _active_grouper


def group_alerts_histogram(
    alerts: list[CanonicalAlert],
    radius: int = 5,
    distance_threshold: float = 0.18,
    w_emb: float = 0.80,
    w_time: float = 0.20,
    w_host: float = 0.0,
    max_time_gap_sec: float = 1800.0,
) -> list[AlertGroup]:
    """
    Non-neural, deterministic local token-histogram grouper using AgglomerativeClustering.
    Selectable behind group_alerts(..., mode="histogram") as a cheap, explainable alternative
    to AlertBERT.
    """
    if not alerts:
        return []

    items = sorted(alerts, key=lambda a: (a.timestamp, a.alertId))
    entity_buckets: dict[tuple[str, str], list[int]] = {}
    for idx, a in enumerate(items):
        entity_buckets.setdefault((a.host, a.sourceIp), []).append(idx)

    groups: list[AlertGroup] = []
    for (host, source_ip), idxs in entity_buckets.items():
        sub_items = [items[i] for i in idxs]
        if len(sub_items) == 1:
            labels = np.array([0], dtype=np.int32)
        else:
            tokens = [map_canonical_alert_to_token(a) for a in sub_items]
            uniq = sorted(set(tokens))
            tok_to_id = {t: i for i, t in enumerate(uniq)}
            ids = [tok_to_id[t] for t in tokens]
            n = len(sub_items)
            v = len(uniq)
            embeddings = np.zeros((n, v), dtype=np.float32)
            for i in range(n):
                lo = max(0, i - radius)
                hi = min(n, i + radius + 1)
                for j in range(lo, hi):
                    embeddings[i, ids[j]] += 1.0
                # Slight extra weight on the alert's own token
                embeddings[i, ids[i]] += 1.0
                norm = float(np.linalg.norm(embeddings[i]))
                if norm > 0:
                    embeddings[i] /= norm

            sub_ts = np.array([_parse_ts_sec(a.timestamp) for a in sub_items], dtype=np.float64)
            sub_hosts = [a.host for a in sub_items]
            labels = cluster_alert_embeddings(
                embeddings=embeddings,
                timestamps=sub_ts,
                hosts=sub_hosts,
                distance_threshold=distance_threshold,
                w_emb=w_emb,
                w_time=w_time,
                w_host=w_host,
                max_time_gap_sec=max_time_gap_sec,
            )

        by_cluster: dict[int, list[CanonicalAlert]] = {}
        for pos, cid in enumerate(labels):
            by_cluster.setdefault(int(cid), []).append(sub_items[pos])

        for cid, c_items in by_cluster.items():
            c_items.sort(key=lambda a: a.timestamp)
            anchor = _pick_anchor(c_items)
            extra = "" if len(by_cluster) == 1 else f"c{cid}"
            groups.append(
                AlertGroup(
                    incident_id=_deterministic_incident_id(host, source_ip, extra=extra),
                    alerts=c_items,
                    anchor=anchor,
                    host=host,
                    source_ip=source_ip,
                    first_seen=c_items[0].timestamp,
                    last_seen=c_items[-1].timestamp,
                    grouping_method="Token-Histogram (eğitimsiz, deterministik)",
                )
            )

    groups.sort(key=lambda g: (-g.anchor.severityScore, -len(g.alerts), g.incident_id))
    return groups


def group_alerts(
    alerts: list[CanonicalAlert],
    mode: str = "alertbert",
    model_dir: str | Path = "/app/models",
) -> list[AlertGroup]:
    if mode == "baseline":
        return group_alerts_baseline(alerts)
    if mode == "histogram":
        return group_alerts_histogram(alerts)
    grouper = get_alertbert_grouper(model_dir)
    if grouper.loaded:
        return grouper.group(alerts)
    return group_alerts_baseline(alerts)
