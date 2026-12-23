from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Any, Literal

from .config import Settings
from .indexer_client import MAX_CASE_COMMENTS, WazuhIndexerClient, utc_now_iso
from .models import CanonicalAlert, Incident

SyncStatus = Literal["synced", "pending_retry", "conflict_skipped"]

# Fixed, documented anchor priority: highest severity -> earliest timestamp -> alertId.
ANCHOR_RULE_DOC = "severityScore desc, timestamp asc, alertId asc (skipping findings already anchored by another incident)"
AUTO_AUTHORS = ("soc-ai-agent", "soc-ai-grouper")


# Shown on Wazuh's own Case management page.
VERDICT_TEXT = {
    "likely_true_positive": "Muhtemel saldiri",
    "likely_false_positive": "Muhtemel yanlis alarm",
    "needs_analyst": "Belirsiz, analist karari gerekli",
}
VERDICT_TAG = {
    "likely_true_positive": "ai-saldiri",
    "likely_false_positive": "ai-yanlis-alarm",
    "needs_analyst": "ai-belirsiz",
}


def behavior_key(src: dict[str, Any]) -> str:
    """What was done, without who or when, so today's activity can be compared with the past."""
    ev = src.get("event") or {}
    port = (src.get("destination") or {}).get("port")
    parts = [str(ev.get("action") or "unknown"), str(ev.get("outcome") or "unknown")]
    return " / ".join(parts + ([f"port {port}"] if port is not None else []))


def _severity_to_priority(severity: str) -> str:
    return {
        "critical": "urgent",
        "high": "high",
        "medium": "medium",
        "low": "low",
    }.get(severity, "medium")


def _extract_owning_incident_id(case_obj: dict[str, Any] | None) -> str | None:
    if not case_obj:
        return None
    for tag in case_obj.get("tags") or []:
        t = str(tag)
        if t.startswith("INC-"):
            return t
    title = str(case_obj.get("title") or "")
    if title.startswith("[INC-") and "]" in title:
        return title[1 : title.index("]")]
    return None


def _capped_comments(
    existing_comments: list[dict[str, Any]],
    author: str,
    comment_text: str,
    now: str,
    max_comments: int = MAX_CASE_COMMENTS,
) -> list[dict[str, Any]]:
    """
    Enforces Wazuh 5.0's 20-comment limit per finding while preserving analyst notes.
    When full: updates the latest soc-ai-agent comment in place instead of dropping analyst comments.
    """
    comments = [dict(c) for c in existing_comments]
    new_entry = {
        "author": author,
        "comment": comment_text,
        "created_at": now,
        "updated_at": now,
    }
    if len(comments) < max_comments:
        comments.append(new_entry)
        return comments

    # At or above limit: prefer overwriting the latest automated comment in place
    if author in AUTO_AUTHORS:
        for idx in range(len(comments) - 1, -1, -1):
            if comments[idx].get("author") in AUTO_AUTHORS:
                comments[idx]["author"] = author
                comments[idx]["comment"] = comment_text
                comments[idx]["updated_at"] = now
                return comments[:max_comments]

    # Otherwise drop the oldest automated comment to preserve human analyst comments
    for idx in range(len(comments)):
        if comments[idx].get("author") in AUTO_AUTHORS:
            comments.pop(idx)
            comments.append(new_entry)
            return comments[:max_comments]

    # Fallback if all 20 comments are human: replace oldest slot to honor hard cap
    comments.pop(0)
    comments.append(new_entry)
    return comments[:max_comments]


class WazuhAdapter:
    """
    Single isolated adapter layer for all Wazuh 5.0 Indexer & Case Management operations.
    Source-of-truth contract:
      - `soc-ai-incidents` is the single source of truth.
      - `wazuh.case` is a concise reflection (summary + incident ID + optional mixed-cluster warning).
      - Never overwrites a `wazuh.case` owned by a different incident ID.
      - Any sync failure is caught and returned as `pending_retry` for later reconciliation.
    """

    def __init__(self, indexer: WazuhIndexerClient, cfg: Settings) -> None:
        self.indexer = indexer
        self.cfg = cfg

    # --- Read operations ---
    def ensure_indices(self) -> None:
        self.indexer.ensure_soc_indices()

    def fetch_findings(self, size: int | None = None) -> list[dict[str, Any]]:
        """Newest `size` findings (default: SOC_AI_MAX_FINDINGS), oldest first."""
        return self.indexer.search_newest(
            self.cfg.findings_pattern,
            {"match_all": {}},
            limit=size or self.cfg.max_findings,
        )

    def fetch_events_by_ip(self, source_ip: str, size: int = 100) -> list[dict[str, Any]]:
        """Newest `size` events of `source_ip`, oldest first."""
        hits = self.indexer.search(
            self.cfg.events_pattern,
            {"term": {"source.ip": source_ip}},
            size=size,
            sort=[{"@timestamp": "desc"}],
        )
        return hits[::-1]

    def fetch_host_system_events(self, host: str, size: int = 20) -> list[dict[str, Any]]:
        return self.indexer.search(
            "wazuh-events-v5-system-activity",
            {"term": {"wazuh.agent.name": host}},
            size=size,
            sort=[{"@timestamp": "desc"}],
        )

    def fetch_findings_by_ids(
        self, doc_ids: list[str], size: int = 100
    ) -> list[dict[str, Any]]:
        if not doc_ids:
            return []
        return self.indexer.search(
            self.cfg.findings_pattern,
            {"ids": {"values": doc_ids[:size]}},
            size=size,
            sort=[{"@timestamp": "asc"}],
        )

    def fetch_host_timeline(
        self,
        host: str,
        start_ts: str | None = None,
        end_ts: str | None = None,
        size: int = 40,
    ) -> list[dict[str, Any]]:
        """Fetches chronological events & findings for `host` (including out-of-cluster neighbors)."""
        must: list[dict[str, Any]] = [{"term": {"wazuh.agent.name": host}}]
        if start_ts or end_ts:
            ts_range: dict[str, str] = {}
            if start_ts:
                ts_range["gte"] = start_ts
            if end_ts:
                ts_range["lte"] = end_ts
            must.append({"range": {"@timestamp": ts_range}})
        query = {"bool": {"must": must}}
        seen: set[tuple[str, str]] = set()
        merged: list[dict[str, Any]] = []
        for pattern in (self.cfg.events_pattern, self.cfg.findings_pattern):
            try:
                hits = self.indexer.search(
                    pattern,
                    query,
                    size=size,
                    # Newest first: what happens after the alerts matters most.
                    sort=[{"@timestamp": "desc"}],
                )
            except Exception:
                hits = []
            for h in hits:
                key = (str(h.get("_index") or ""), str(h.get("_id") or ""))
                if key in seen:
                    continue
                seen.add(key)
                merged.append(h)
        merged.sort(
            key=lambda h: str(((h.get("_source") or {}).get("@timestamp")) or "")
        )
        return merged[-size:]

    def count_similar_past_events(
        self,
        source_ip: str,
        host: str,
        before_ts: str,
        lookback_days: int = 30,
    ) -> dict[str, Any]:
        """Counts recurring historical events from `source_ip` on `host` prior to `before_ts - 1h`."""
        try:
            ref_dt = dt.datetime.fromisoformat(before_ts.replace("Z", "+00:00"))
        except ValueError:
            ref_dt = dt.datetime.now(dt.timezone.utc)
        cutoff_hi = ref_dt - dt.timedelta(hours=1)
        cutoff_lo = ref_dt - dt.timedelta(days=max(1, lookback_days))

        hits = self.indexer.search(
            self.cfg.events_pattern,
            {
                "bool": {
                    "must": [
                        {"term": {"source.ip": source_ip}},
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": cutoff_lo.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                    "lte": cutoff_hi.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                }
                            }
                        },
                    ]
                }
            },
            size=500,
            sort=[{"@timestamp": "desc"}],
        )
        matches: list[dict[str, Any]] = []
        behaviors: Counter[str] = Counter()
        for h in hits:
            src = h.get("_source") or {}
            ag_name = str(((src.get("wazuh") or {}).get("agent") or {}).get("name") or "")
            if host and ag_name and ag_name != host:
                continue
            ts_str = str(src.get("@timestamp") or "")
            try:
                ev_dt = dt.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except ValueError:
                continue
            if cutoff_lo <= ev_dt <= cutoff_hi:
                ev = src.get("event") or {}
                behaviors[behavior_key(src)] += 1
                matches.append(
                    {
                        "sourceIndex": str(h.get("_index") or ""),
                        "docId": str(h.get("_id") or ""),
                        "timestamp": ts_str,
                        "original": str(ev.get("original") or "")[:180],
                    }
                )
        return {
            "sourceIp": source_ip,
            "host": host,
            "lookbackDays": lookback_days,
            "historicalCount": len(matches),
            "activeDays": len({m["timestamp"][:10] for m in matches}),
            "behaviorCounts": dict(behaviors.most_common(12)),
            "samples": matches[:8],
        }

    def verify_document(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        return self.indexer.get_doc(index_name, doc_id)

    def read_finding_case(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        doc = self.indexer.get_doc(index_name, doc_id)
        if not doc:
            return None
        return ((doc.get("_source") or {}).get("wazuh") or {}).get("case")

    # --- Anchor selection with collision protection ---
    def select_anchor_finding(
        self,
        candidates: list[CanonicalAlert],
        incident_id: str,
        preferred_anchor_id: str | None = None,
    ) -> tuple[CanonicalAlert, bool]:
        """
        Deterministically selects the anchor finding for `incident_id`.
        Returns (chosen_alert, has_conflict).
        `has_conflict=True` means EVERY candidate is already owned by another incident;
        the caller MUST NOT overwrite that finding's `wazuh.case`.
        """
        ordered = sorted(
            candidates,
            key=lambda a: (
                0 if (preferred_anchor_id and a.alertId == preferred_anchor_id) else 1,
                -a.severityScore,
                a.timestamp,
                a.alertId,
            ),
        )
        try:
            for cand in ordered:
                existing_case = self.read_finding_case(cand.sourceIndex, cand.alertId)
                owner = _extract_owning_incident_id(existing_case)
                if owner is None or owner == incident_id:
                    return cand, False
        except Exception:
            # Transient Indexer read failure: return top deterministic anchor without
            # flagging a conflict so caller persists SoT first and sync records pending_retry.
            return ordered[0], False
        # Every candidate belongs to another incident — return top deterministically, flag conflict
        return ordered[0], True

    # --- Case reflection writes (concise, capped, fault-tolerant) ---
    def _build_grouping_summary_comment(self, incident: Incident) -> str:
        hosts_str = ", ".join(incident.hosts or [incident.host])
        alert_types = ", ".join((incident.topAlertTypes or [incident.title])[:3])
        msg = (
            f"[{incident.id}] "
            f"{incident.rawAlertCount} alarm | "
            f"Hostlar: {hosts_str} | "
            f"Zaman: {incident.firstSeen} - {incident.lastSeen} | "
            f"Severity: {incident.severity} | "
            f"Turler: {alert_types}"
        )
        if incident.mixedClusterWarning:
            msg = (
                f"{msg} | UYARI: Karisik kume "
                f"({incident.mixedClusterReason or 'coklu alarm tipi'})."
            )
        return msg

    @staticmethod
    def _latest_auto_comment(
        comments: list[dict[str, Any]],
        authors: tuple[str, ...] = AUTO_AUTHORS,
    ) -> str | None:
        for idx in range(len(comments) - 1, -1, -1):
            if comments[idx].get("author") in authors:
                return str(comments[idx].get("comment") or "")
        return None

    def sync_grouping_case(
        self,
        incident: Incident,
        anchor_conflict: bool = False,
    ) -> tuple[SyncStatus, str | None]:
        """
        Idempotently opens/updates a concise wazuh.case on the anchor finding directly
        after grouping (without waiting for agent investigation).
        Never creates a duplicate case, never duplicates identical comments, and preserves
        analyst decision/status/notes.
        """
        if anchor_conflict:
            return (
                "conflict_skipped",
                "All candidate findings are already anchored by another incident; preserved existing wazuh.case.",
            )
        try:
            existing_case = self.read_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId
            )
            owner = _extract_owning_incident_id(existing_case)
            if owner is not None and owner != incident.id:
                return (
                    "conflict_skipped",
                    f"Anchor {incident.anchorFindingId} is owned by {owner}; refusing overwrite.",
                )

            now = utc_now_iso()
            summary_comment = self._build_grouping_summary_comment(incident)
            if incident.analystDecision == "true_positive":
                wazuh_status = "acknowledged"
            elif incident.analystDecision == "false_positive":
                wazuh_status = "completed"
            elif existing_case and existing_case.get("status"):
                wazuh_status = str(existing_case["status"])
            else:
                wazuh_status = (
                    "completed"
                    if incident.caseStatus == "false_positive"
                    else incident.caseStatus
                )

            if not existing_case:
                init_comments = _capped_comments([], "soc-ai-grouper", summary_comment, now)
                if incident.analystDecision != "pending" and incident.analystNote:
                    carried = (
                        f"[{incident.id}] Birlesen analist karari ({incident.analystDecision}): "
                        f"{incident.analystNote}"
                    )[:350]
                    init_comments = _capped_comments(init_comments, "analyst", carried, now)
                case_obj: dict[str, Any] = {
                    "title": f"[{incident.id}] {incident.title}",
                    "description": summary_comment[:300],
                    "status": wazuh_status,
                    "severity": incident.severity,
                    "priority": _severity_to_priority(incident.severity),
                    "tlp": "TLP:AMBER",
                    "tags": [incident.id, "soc-ai", "grouping"]
                    + (["mixed-cluster"] if incident.mixedClusterWarning else []),
                    "user": {"name": "soc-ai-grouper"},
                    "created_at": now,
                    "updated_at": now,
                    "comments": init_comments,
                }
            else:
                existing_comments = list(existing_case.get("comments") or [])
                existing_tags = list(existing_case.get("tags") or [])
                desired_tags = list(
                    dict.fromkeys(existing_tags + [incident.id, "soc-ai", "grouping"])
                )
                if incident.mixedClusterWarning and "mixed-cluster" not in desired_tags:
                    desired_tags.append("mixed-cluster")

                desired_priority = _severity_to_priority(incident.severity)
                latest_auto = self._latest_auto_comment(existing_comments, AUTO_AUTHORS)
                comment_unchanged = latest_auto == summary_comment
                note_missing = bool(
                    incident.analystDecision != "pending"
                    and incident.analystNote
                    and not any(
                        incident.analystNote in str(c.get("comment") or "")
                        for c in existing_comments
                    )
                )
                severity_unchanged = (
                    existing_case.get("severity") == incident.severity
                    and existing_case.get("priority") == desired_priority
                )
                if (
                    comment_unchanged
                    and not note_missing
                    and severity_unchanged
                    and existing_case.get("status") == wazuh_status
                    and existing_tags == desired_tags
                ):
                    return "synced", None

                case_obj = dict(existing_case)
                case_obj["status"] = wazuh_status
                case_obj["severity"] = incident.severity
                case_obj["priority"] = desired_priority
                case_obj["updated_at"] = now
                case_obj["tags"] = desired_tags
                updated_comments = existing_comments
                if not comment_unchanged:
                    updated_comments = _capped_comments(
                        updated_comments, "soc-ai-grouper", summary_comment, now
                    )
                if note_missing and incident.analystNote:
                    carried = (
                        f"[{incident.id}] Birlesen analist karari ({incident.analystDecision}): "
                        f"{incident.analystNote}"
                    )[:350]
                    updated_comments = _capped_comments(
                        updated_comments, "analyst", carried, now
                    )
                case_obj["comments"] = updated_comments

            self.indexer.update_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId, case_obj
            )
            return "synced", None
        except Exception as exc:
            return "pending_retry", str(exc)

    def close_merged_case(
        self,
        old_incident: Incident,
        target_incident_id: str,
    ) -> tuple[SyncStatus, str | None]:
        """
        Idempotently closes an absorbed incident's Wazuh case with a merge comment,
        preserving all prior analyst comments and never overwriting another incident's case.
        """
        try:
            existing_case = self.read_finding_case(
                old_incident.anchorFindingIndex, old_incident.anchorFindingId
            )
            owner = _extract_owning_incident_id(existing_case)
            if owner is not None and owner != old_incident.id:
                return (
                    "conflict_skipped",
                    f"Anchor {old_incident.anchorFindingId} is owned by {owner}; refusing merge close.",
                )
            now = utc_now_iso()
            close_comment = f"[{old_incident.id}] {target_incident_id} ile birleştirildi."
            existing_comments = list((existing_case or {}).get("comments") or [])
            existing_tags = list((existing_case or {}).get("tags") or [])
            desired_tags = list(
                dict.fromkeys(existing_tags + [old_incident.id, "soc-ai", "merged"])
            )
            already_commented = any(
                close_comment in str(c.get("comment") or "") for c in existing_comments
            )
            if (
                existing_case
                and existing_case.get("status") == "completed"
                and existing_tags == desired_tags
                and already_commented
            ):
                return "synced", None

            if not existing_case:
                case_obj: dict[str, Any] = {
                    "title": f"[{old_incident.id}] {old_incident.title}",
                    "description": old_incident.summary[:300],
                    "status": "completed",
                    "severity": old_incident.severity,
                    "priority": _severity_to_priority(old_incident.severity),
                    "tlp": "TLP:AMBER",
                    "tags": desired_tags,
                    "user": {"name": "soc-ai-grouper"},
                    "created_at": now,
                    "updated_at": now,
                    "comments": _capped_comments([], "soc-ai-grouper", close_comment, now),
                }
            else:
                case_obj = dict(existing_case)
                case_obj["status"] = "completed"
                case_obj["updated_at"] = now
                case_obj["tags"] = desired_tags
                if not already_commented:
                    case_obj["comments"] = _capped_comments(
                        existing_comments, "soc-ai-grouper", close_comment, now
                    )
            self.indexer.update_finding_case(
                old_incident.anchorFindingIndex, old_incident.anchorFindingId, case_obj
            )
            return "synced", None
        except Exception as exc:
            return "pending_retry", str(exc)

    def sync_merge_conflict_warning(
        self,
        incident: Incident,
    ) -> tuple[SyncStatus, str | None]:
        """Idempotently records a merge-conflict warning on an incident's Wazuh case."""
        if not incident.mergeConflictReason:
            return "synced", None
        try:
            existing_case = self.read_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId
            )
            owner = _extract_owning_incident_id(existing_case)
            if owner is not None and owner != incident.id:
                return (
                    "conflict_skipped",
                    f"Anchor {incident.anchorFindingId} is owned by {owner}; refusing warning write.",
                )
            now = utc_now_iso()
            warn_comment = f"[{incident.id}] UYARI: {incident.mergeConflictReason}"[:350]
            existing_comments = list((existing_case or {}).get("comments") or [])
            existing_tags = list((existing_case or {}).get("tags") or [])
            desired_tags = list(
                dict.fromkeys(existing_tags + [incident.id, "soc-ai", "merge-conflict"])
            )
            already_warned = any(
                warn_comment in str(c.get("comment") or "") for c in existing_comments
            )
            if existing_case and already_warned and existing_tags == desired_tags:
                return "synced", None

            case_obj = dict(existing_case or {})
            case_obj.setdefault("title", f"[{incident.id}] {incident.title}")
            case_obj.setdefault("description", incident.summary[:300])
            case_obj.setdefault(
                "status",
                "completed" if incident.caseStatus == "false_positive" else incident.caseStatus,
            )
            case_obj.setdefault("severity", incident.severity)
            case_obj.setdefault("priority", _severity_to_priority(incident.severity))
            case_obj.setdefault("tlp", "TLP:AMBER")
            case_obj.setdefault("user", {"name": "soc-ai-grouper"})
            case_obj.setdefault("created_at", now)
            case_obj["updated_at"] = now
            case_obj["tags"] = desired_tags
            if not already_warned:
                case_obj["comments"] = _capped_comments(
                    existing_comments, "soc-ai-grouper", warn_comment, now
                )
            self.indexer.update_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId, case_obj
            )
            return "synced", None
        except Exception as exc:
            return "pending_retry", str(exc)

    def _build_agent_summary_comment(
        self,
        incident: Incident,
        verified_count: int,
    ) -> str:
        if incident.investigationMode != "llm":
            msg = f"[{incident.id}] {incident.rawAlertCount} alarm. AI incelemesi yapilamadi; karar analistte."
        else:
            msg = (
                f"[{incident.id}] AI degerlendirmesi: {VERDICT_TEXT[incident.verdict]} "
                f"(%{int(incident.confidence * 100)}), {verified_count} kanit dogrulandi, {incident.rawAlertCount} alarm. {incident.summary}"
            )
            if len(msg) > 330:
                msg = msg[:330].rsplit(" ", 1)[0] + "..."
        if incident.mixedClusterWarning:
            msg = f"{msg} | UYARI: Karisik kume ({incident.mixedClusterReason or 'coklu alarm tipi'})."
        return msg

    def sync_incident_case(
        self,
        incident: Incident,
        verified_count: int,
        anchor_conflict: bool = False,
    ) -> tuple[SyncStatus, str | None]:
        if anchor_conflict:
            return (
                "conflict_skipped",
                f"All candidate findings are already anchored by another incident; preserved existing wazuh.case.",
            )
        try:
            existing_case = self.read_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId
            )
            owner = _extract_owning_incident_id(existing_case)
            if owner is not None and owner != incident.id:
                return (
                    "conflict_skipped",
                    f"Anchor {incident.anchorFindingId} is owned by {owner}; refusing overwrite.",
                )
            now = utc_now_iso()
            summary_comment = self._build_agent_summary_comment(incident, verified_count)
            wazuh_status = (
                "completed" if incident.caseStatus == "false_positive" else incident.caseStatus
            )
            if not existing_case:
                case_obj: dict[str, Any] = {
                    "title": f"[{incident.id}] {incident.title}",
                    "description": incident.summary[:300],
                    "status": wazuh_status,
                    "severity": incident.severity,
                    "priority": _severity_to_priority(incident.severity),
                    "tlp": "TLP:AMBER",
                    "tags": [incident.id, "soc-ai", incident.verdict]
                    + (["mixed-cluster"] if incident.mixedClusterWarning else []),
                    "user": {"name": "soc-ai-agent"},
                    "created_at": now,
                    "updated_at": now,
                    "comments": _capped_comments([], "soc-ai-agent", summary_comment, now),
                }
            else:
                existing_comments = list(existing_case.get("comments") or [])
                existing_tags = list(existing_case.get("tags") or [])
                tags = [t for t in existing_tags if t not in VERDICT_TAG.values()]
                tags = list(dict.fromkeys(tags + [incident.id, "soc-ai"]))
                if incident.investigationMode == "llm":
                    tags.append(VERDICT_TAG[incident.verdict])
                if incident.mixedClusterWarning and "mixed-cluster" not in tags:
                    tags.append("mixed-cluster")
                latest_agent = self._latest_auto_comment(
                    existing_comments, ("soc-ai-agent",)
                )
                comment_unchanged = latest_agent == summary_comment
                if (
                    comment_unchanged
                    and existing_case.get("status") == wazuh_status
                    and existing_tags == tags
                ):
                    return "synced", None
                case_obj = dict(existing_case)
                case_obj["title"] = f"[{incident.id}] {incident.title}"
                case_obj["status"] = wazuh_status
                case_obj["updated_at"] = now
                case_obj["tags"] = tags
                if not comment_unchanged:
                    case_obj["comments"] = _capped_comments(
                        existing_comments,
                        "soc-ai-agent",
                        summary_comment,
                        now,
                    )
            self.indexer.update_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId, case_obj
            )
            return "synced", None
        except Exception as exc:
            return "pending_retry", str(exc)

    def sync_analyst_feedback(
        self,
        incident: Incident,
        wazuh_status: str,
        comment_text: str,
        author: str = "analyst",
    ) -> tuple[SyncStatus, str | None]:
        """Reflects analyst verdict onto Wazuh Case; never throws or overwrites another incident."""
        try:
            existing_case = self.read_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId
            )
            owner = _extract_owning_incident_id(existing_case)
            if owner is not None and owner != incident.id:
                return (
                    "conflict_skipped",
                    f"Anchor {incident.anchorFindingId} is owned by {owner}; feedback kept in soc-ai-incidents only.",
                )
            now = utc_now_iso()
            case_obj = dict(existing_case or {})
            concise = f"[{incident.id}] {comment_text}"[:350]
            case_obj["comments"] = _capped_comments(
                list(case_obj.get("comments") or []), author, concise, now
            )
            case_obj["status"] = wazuh_status
            case_obj["updated_at"] = now
            case_obj.setdefault("created_at", now)
            case_obj.setdefault("title", f"[{incident.id}] {incident.title}")
            case_obj.setdefault("description", incident.summary[:300])
            case_obj.setdefault("severity", incident.severity)
            case_obj.setdefault("priority", _severity_to_priority(incident.severity))
            case_obj.setdefault("tlp", "TLP:AMBER")
            case_obj.setdefault("user", {"name": author})
            case_obj.setdefault("tags", [incident.id, "soc-ai"])
            self.indexer.update_finding_case(
                incident.anchorFindingIndex, incident.anchorFindingId, case_obj
            )
            return "synced", None
        except Exception as exc:
            return "pending_retry", str(exc)

    def reconcile_pending_cases(self) -> dict[str, Any]:
        """Retries wazuh.case reflection for all incidents marked `pending_retry` in SoT."""
        hits = self.indexer.search(
            self.cfg.incidents_index,
            {"term": {"caseSyncStatus": "pending_retry"}},
            size=200,
        )
        reconciled = 0
        still_pending = 0
        skipped = 0
        for h in hits:
            inc = Incident.model_validate(h["_source"])
            verified_cnt = sum(1 for e in inc.evidence if e.verified)
            if inc.mergedInto:
                status, err = self.close_merged_case(inc, inc.mergedInto)
            elif inc.mergeConflictWarning and inc.mergeConflictReason:
                status, err = self.sync_merge_conflict_warning(inc)
            elif inc.analystDecision != "pending":
                w_status = (
                    "acknowledged"
                    if inc.analystDecision == "true_positive"
                    else "completed"
                )
                note = f"Analist karari: {inc.analystDecision}."
                if inc.analystNote:
                    note = f"{note} Not: {inc.analystNote}"
                status, err = self.sync_analyst_feedback(inc, w_status, note)
            else:
                if not inc.agentTrace:
                    status, err = self.sync_grouping_case(inc)
                else:
                    status, err = self.sync_incident_case(inc, verified_cnt)
            inc.caseSyncStatus = status
            inc.caseSyncError = err
            inc.updatedAt = utc_now_iso()
            self.indexer.index_doc(
                self.cfg.incidents_index, inc.id, inc.model_dump(), refresh=True
            )
            if status == "synced":
                reconciled += 1
            elif status == "conflict_skipped":
                skipped += 1
            else:
                still_pending += 1
        return {
            "checked": len(hits),
            "reconciled": reconciled,
            "conflictSkipped": skipped,
            "stillPending": still_pending,
        }
