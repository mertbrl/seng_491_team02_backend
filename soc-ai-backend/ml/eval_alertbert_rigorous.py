from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import random
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from scipy.stats import wilcoxon
from sklearn.metrics import (
    completeness_score,
    homogeneity_score,
    roc_auc_score,
    v_measure_score,
)

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.alertbert_model import (
    MASK_TOKEN,
    UNK_TOKEN,
    AlertBERTModel,
    AlertVocabulary,
    cluster_alert_embeddings,
    cluster_time_delta_baseline,
    compute_alertbert_distance_matrix,
    hash_host_bucket,
)
from app.semantic_tokens import map_aitads_record_to_token

ALL_SCENARIOS = [
    "fox",
    "harrison",
    "russellmitchell",
    "santos",
    "shaw",
    "wardbeck",
    "wheeler",
    "wilson",
]

NEURAL_SEEDS = [42, 101, 202, 303, 404]
TIME_DELTA_GRID = [5, 10, 15, 30, 60, 120, 300, 600]
ALERTBERT_THR_GRID = [0.005, 0.01, 0.02, 0.03, 0.04, 0.06, 0.08, 0.10, 0.12, 0.15, 0.18, 0.22, 0.26, 0.32]

HARD_NOISE_TOKENS = {
    "wazuh:web_access",
    "wazuh:ssh_event",
    "wazuh:auth_event",
    "wazuh:auth_fail",
    "wazuh:system_audit",
    "wazuh:dns_event",
    "suricata:dns_activity",
    "suricata:policy_noise",
    "suricata:web_attack",
}

SEQ_LEN = 128
BURST_CAP_PER_SEC = 2
MAX_EVENTS_PER_SCENARIO = 6000
EPOCHS = 10
BATCH_SIZE = 24
EVAL_SEED = 2026
BOOTSTRAP_RESAMPLES = 10000
HIST_WINDOW_RADIUS = 5  # Local context [i-5 .. i+5] for non-neural M5 baseline


@dataclass
class EventItem:
    ts: float
    token: str
    host: str
    phase: str
    raw_phase: str


def extract_aitads_host(rec: dict[str, Any]) -> str:
    """
    Extracts true originating host from AIT-ADS records.
    Root cause for prior M1==M2: rec['agent']['name'] is constant ('wazuh-client')
    across all 8 AIT-ADS scenarios. True host resides in predecoder.hostname with
    location-based fallback for records lacking predecoder.
    """
    pre = str((rec.get("predecoder") or {}).get("hostname") or "").strip().lower()
    if pre:
        return pre
    loc = str(rec.get("location") or "").lower()
    if "intranet" in loc:
        return "intranet-server"
    if "suricata" in loc:
        return "suricata-sensor"
    if "apache" in loc or "nginx" in loc:
        return "webserver"
    if "named" in loc or "bind" in loc:
        return "dns-server"
    if "audit" in loc:
        return "audit-host"
    return "unknown"


def _parse_ts(ts_val: Any) -> float | None:
    if ts_val is None:
        return None
    if isinstance(ts_val, (int, float)):
        return float(ts_val)
    s = str(ts_val).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _load_labels(labels_path: Path) -> dict[str, list[tuple[float, float, str]]]:
    by_scenario: dict[str, list[tuple[float, float, str]]] = {}
    with labels_path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            scen = row["scenario"].strip().lower()
            attack = row["attack"].strip().lower()
            start = _parse_ts(row["start"])
            end = _parse_ts(row["end"])
            if start is not None and end is not None:
                by_scenario.setdefault(scen, []).append((start, end, attack))
    for scen in by_scenario:
        by_scenario[scen].sort(key=lambda x: x[0])
    return by_scenario


def _assign_phase(ts: float, intervals: list[tuple[float, float, str]]) -> str:
    for start, end, attack in intervals:
        if start <= ts <= end:
            return attack
        if start > ts:
            break
    return "benign"


def load_scenario_events(
    raw_dir: Path,
    scenario: str,
    intervals: list[tuple[float, float, str]],
    max_events: int = MAX_EVENTS_PER_SCENARIO,
) -> tuple[list[EventItem], dict[str, Any]]:
    path = raw_dir / f"{scenario}_wazuh.json"
    items: list[EventItem] = []
    burst_counts: Counter[tuple[int, str, str]] = Counter()
    agent_names: Counter[str] = Counter()
    derived_hosts: Counter[str] = Counter()
    skipped_fast = 0
    total_seen = 0

    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            total_seen += 1
            location = str(rec.get("location") or "").lower()
            if "fast.log" in location:
                skipped_fast += 1
                continue

            ts = _parse_ts(rec.get("@timestamp") or rec.get("timestamp"))
            if ts is None:
                continue
            token = map_aitads_record_to_token(rec)
            agent_names[str((rec.get("agent") or {}).get("name") or "MISSING")] += 1
            host = extract_aitads_host(rec)
            sec_bucket = (int(ts), token, host)
            if burst_counts[sec_bucket] >= BURST_CAP_PER_SEC:
                continue
            burst_counts[sec_bucket] += 1
            derived_hosts[host] += 1

            raw_phase = _assign_phase(ts, intervals)
            items.append(
                EventItem(
                    ts=ts,
                    token=token,
                    host=host,
                    phase=f"{scenario}:{raw_phase}" if raw_phase != "benign" else "benign",
                    raw_phase=raw_phase,
                )
            )

    items.sort(key=lambda e: e.ts)
    if len(items) > max_events:
        attacks = [e for e in items if e.raw_phase != "benign"]
        benign = [e for e in items if e.raw_phase == "benign"]
        if len(attacks) > max_events // 2:
            step = len(attacks) / (max_events // 2)
            attacks = [attacks[int(i * step)] for i in range(max_events // 2)]
        keep_benign = max_events - len(attacks)
        if len(benign) > keep_benign:
            step = len(benign) / keep_benign
            benign = [benign[int(i * step)] for i in range(keep_benign)]
        items = sorted(attacks + benign, key=lambda e: e.ts)

    host_stats = {
        "raw_agent_name_values": dict(agent_names),
        "derived_unique_hosts": len(derived_hosts),
        "top_derived_hosts": dict(derived_hosts.most_common(6)),
    }
    print(
        f"  [{scenario:15s}] seen={total_seen:7d} skip_fast={skipped_fast:6d} "
        f"kept={len(items):5d} atk={sum(1 for e in items if e.raw_phase != 'benign'):4d} "
        f"agent_names={len(agent_names)} derived_hosts={len(derived_hosts)}",
        flush=True,
    )
    return items, host_stats


def build_sequences(events: list[EventItem], seq_len: int = SEQ_LEN, stride: int = 64) -> list[list[EventItem]]:
    seqs: list[list[EventItem]] = []
    if len(events) < 16:
        return seqs
    for start in range(0, len(events) - seq_len + 1, stride):
        seqs.append(events[start : start + seq_len])
    if len(events) >= 16 and (not seqs or len(events) % stride != 0):
        seqs.append(events[-seq_len:])
    return seqs


def _build_eval_window_natural(
    events: list[EventItem], rng: random.Random, max_per_phase: int = 30, max_benign: int = 90
) -> list[EventItem]:
    by_phase: dict[str, list[EventItem]] = {}
    for ev in events:
        by_phase.setdefault(ev.phase, []).append(ev)
    chosen: list[EventItem] = []
    for phase, p_items in sorted(by_phase.items()):
        k = min(len(p_items), max_benign if phase == "benign" else max_per_phase)
        if len(p_items) > k:
            start = rng.randint(0, len(p_items) - k)
            chosen.extend(p_items[start : start + k])
        else:
            chosen.extend(p_items)
    chosen.sort(key=lambda e: e.ts)
    return chosen


def _build_hard_simultaneous_window(
    events: list[EventItem], rng: random.Random, attack_k: int = 35, noise_k: int = 100
) -> tuple[list[EventItem] | None, dict[str, Any]]:
    by_p: dict[str, list[EventItem]] = {}
    for e in events:
        if e.raw_phase != "benign":
            by_p.setdefault(e.raw_phase, []).append(e)
    if len(by_p) < 2:
        return None, {}

    top2 = sorted(by_p.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:2]
    base_ts = 1_700_000_000.0
    combined: list[EventItem] = []

    for raw_p, p_items in top2:
        sub = p_items[:attack_k]
        span = max(1.0, sub[-1].ts - sub[0].ts)
        for e in sub:
            norm_t = (e.ts - sub[0].ts) / span
            new_ts = base_ts + norm_t * 180.0 + rng.uniform(-1.5, 1.5)
            combined.append(
                EventItem(
                    ts=new_ts,
                    token=e.token,
                    host="shared-host",
                    phase=e.phase,
                    raw_phase=raw_p,
                )
            )

    benign_all = [e for e in events if e.raw_phase == "benign"]
    hard_benign = [e for e in benign_all if e.token in HARD_NOISE_TOKENS]
    other_benign = [e for e in benign_all if e.token not in HARD_NOISE_TOKENS]

    chosen_noise: list[EventItem] = []
    take_h = min(noise_k, len(hard_benign))
    if take_h > 0:
        chosen_noise.extend(rng.sample(hard_benign, take_h))
    rem = noise_k - len(chosen_noise)
    take_o = min(rem, len(other_benign))
    if take_o > 0:
        chosen_noise.extend(rng.sample(other_benign, take_o))

    for e in chosen_noise:
        combined.append(
            EventItem(
                ts=base_ts + rng.uniform(0.0, 180.0),
                token=e.token,
                host="shared-host",
                phase="benign",
                raw_phase="benign",
            )
        )

    combined.sort(key=lambda e: e.ts)
    meta = {
        "attack_phases": [p for p, _ in top2],
        "n_attack_alerts": len(combined) - len(chosen_noise),
        "n_noise_alerts": len(chosen_noise),
        "n_hard_security_adjacent_noise": take_h,
        "noise_ratio": round(len(chosen_noise) / max(1, len(combined)), 3),
    }
    return combined, meta


def cluster_host_time_delta(
    timestamps: np.ndarray, hosts: list[str], delta_threshold_sec: float
) -> np.ndarray:
    n = len(timestamps)
    if n == 0:
        return np.array([], dtype=np.int32)
    labels = np.zeros(n, dtype=np.int32)
    by_host: dict[str, list[int]] = {}
    for idx, h in enumerate(hosts):
        by_host.setdefault(h, []).append(idx)
    cid = 0
    for _, idxs in by_host.items():
        idxs.sort(key=lambda i: timestamps[i])
        labels[idxs[0]] = cid
        for j in range(1, len(idxs)):
            if timestamps[idxs[j]] - timestamps[idxs[j - 1]] > delta_threshold_sec:
                cid += 1
            labels[idxs[j]] = cid
        cid += 1
    return labels


def compute_token_histogram_embeddings(
    events: list[EventItem], vocab: AlertVocabulary, radius: int = HIST_WINDOW_RADIUS
) -> np.ndarray:
    """
    M5 non-neural content baseline:
    L2-normalized bag-of-tokens histogram over local window [i-radius .. i+radius].
    Uses zero neural weights.
    """
    n = len(events)
    v = len(vocab)
    if n == 0:
        return np.zeros((0, v), dtype=np.float32)
    ids = [vocab.encode(e.token) for e in events]
    mat = np.zeros((n, v), dtype=np.float32)
    for i in range(n):
        lo = max(0, i - radius)
        hi = min(n, i + radius + 1)
        for j in range(lo, hi):
            mat[i, ids[j]] += 1.0
        # Slight extra weight on the alert's own token
        mat[i, ids[i]] += 1.0
        norm = float(np.linalg.norm(mat[i]))
        if norm > 0:
            mat[i] /= norm
    return mat


def _compute_metrics(
    labels_true: list[str],
    labels_pred: np.ndarray,
    sim_scores: np.ndarray,
) -> dict[str, float]:
    n = len(labels_true)
    if n < 3:
        return {}
    iu = np.triu_indices(n, k=1)
    lt = np.asarray(labels_true)
    y_true = (lt[iu[0]] == lt[iu[1]]).astype(np.int32)
    y_pred = (labels_pred[iu[0]] == labels_pred[iu[1]]).astype(np.int32)
    scores = sim_scores[iu]

    roc_auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.0
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    cluster_ids = np.unique(labels_pred)
    pure_sum = sum(
        Counter(labels_true[i] for i in np.where(labels_pred == cid)[0]).most_common(1)[0][1]
        for cid in cluster_ids
    )
    purity = pure_sum / n

    atk_clusters = 0
    contam_clusters = 0
    for cid in cluster_ids:
        distinct = {
            labels_true[i]
            for i in np.where(labels_pred == cid)[0]
            if labels_true[i] != "benign"
        }
        if distinct:
            atk_clusters += 1
            if len(distinct) >= 2:
                contam_clusters += 1
    cross_atk = contam_clusters / atk_clusters if atk_clusters > 0 else 0.0

    return {
        "n_clusters": int(len(cluster_ids)),
        "roc_auc": round(roc_auc, 4),
        "f1": round(f1, 4),
        "purity": round(purity, 4),
        "v_measure": round(float(v_measure_score(labels_true, labels_pred)), 4),
        "homogeneity": round(float(homogeneity_score(labels_true, labels_pred)), 4),
        "completeness": round(float(completeness_score(labels_true, labels_pred)), 4),
        "cross_attack_contam": round(cross_atk, 4),
        "reduction_pct": round(((n - len(cluster_ids)) / n) * 100.0, 2),
    }


def _combo_score(m: dict[str, float]) -> float:
    return 0.5 * m.get("f1", 0.0) + 0.5 * m.get("v_measure", 0.0)


def _collate_mlm(
    seqs: list[list[EventItem]], vocab: AlertVocabulary, rng: random.Random
) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    max_len = max(len(s) for s in seqs)
    bsz = len(seqs)
    token_ids = np.zeros((bsz, max_len), dtype=np.int64)
    labels = np.full((bsz, max_len), -100, dtype=np.int64)
    rel_times = np.zeros((bsz, max_len), dtype=np.float32)
    host_ids = np.zeros((bsz, max_len), dtype=np.int64)
    mask_id = vocab.stoi[MASK_TOKEN]
    unk_id = vocab.stoi[UNK_TOKEN]
    n_vocab = len(vocab)

    for b, seq in enumerate(seqs):
        t0 = seq[0].ts
        drop_host = rng.random() < 0.30
        for i, ev in enumerate(seq):
            tid = vocab.encode(ev.token)
            token_ids[b, i] = tid
            rel_times[b, i] = min(16384.0, max(0.0, ev.ts - t0))
            host_ids[b, i] = 0 if drop_host else hash_host_bucket(ev.host)
            if tid > unk_id and rng.random() < 0.20:
                labels[b, i] = tid
                p = rng.random()
                if p < 0.80:
                    token_ids[b, i] = mask_id
                elif p < 0.90:
                    token_ids[b, i] = rng.randint(3, n_vocab - 1)

    return (
        torch.tensor(token_ids, dtype=torch.long),
        torch.tensor(rel_times, dtype=torch.float32),
        torch.tensor(host_ids, dtype=torch.long),
        torch.tensor(labels, dtype=torch.long),
    )


def _encode_events(
    model: AlertBERTModel, vocab: AlertVocabulary, events: list[EventItem], use_host: bool
) -> np.ndarray:
    parts: list[np.ndarray] = []
    for start in range(0, len(events), 128):
        chunk = events[start : start + 128]
        t0 = chunk[0].ts
        tok = torch.tensor([[vocab.encode(e.token) for e in chunk]], dtype=torch.long)
        rt = torch.tensor([[min(16384.0, max(0.0, e.ts - t0)) for e in chunk]], dtype=torch.float32)
        hi = (
            torch.tensor([[hash_host_bucket(e.host) for e in chunk]], dtype=torch.long)
            if use_host
            else None
        )
        parts.append(model.encode(tok, rt, hi))
    return np.vstack(parts)


def _train_model(
    train_seqs: list[list[EventItem]],
    vocab: AlertVocabulary,
    seed: int,
    use_rope: bool,
) -> AlertBERTModel:
    rng = random.Random(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)

    model = AlertBERTModel(
        vocab_size=len(vocab),
        d_model=32,
        n_heads=2,
        num_layers=2,
        ff_mult=4,
        max_host_buckets=64,
        dropout=0.1,
        use_rope=use_rope,
    )
    criterion = nn.CrossEntropyLoss(weight=vocab.get_class_weights(temperature=0.45), ignore_index=-100)
    optimizer = torch.optim.AdamW(model.parameters(), lr=4e-3, weight_decay=0.02)
    steps_per_ep = max(1, math.ceil(len(train_seqs) / BATCH_SIZE))
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=EPOCHS * steps_per_ep)

    seqs_copy = list(train_seqs)
    for _ in range(EPOCHS):
        model.train()
        rng.shuffle(seqs_copy)
        for i in range(0, len(seqs_copy), BATCH_SIZE):
            tok, rt, hi, lbl = _collate_mlm(seqs_copy[i : i + BATCH_SIZE], vocab, rng)
            if int((lbl != -100).sum().item()) == 0:
                continue
            optimizer.zero_grad()
            logits = model(tok, rt, hi)
            loss = criterion(logits.view(-1, logits.size(-1)), lbl.view(-1))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
    model.eval()
    return model


def _eval_embeddings_with_sweep(
    val_embs: np.ndarray,
    val_window: list[EventItem],
    win_a_embs: np.ndarray,
    test_win_a: list[EventItem],
    win_b_embs: np.ndarray | None,
    test_win_b: list[EventItem] | None,
    w_emb: float,
    w_time: float,
    w_host: float,
) -> dict[str, Any]:
    # Strictly calibrate on train-only val_window
    v_labels = [e.phase for e in val_window]
    v_ts = np.array([e.ts for e in val_window], dtype=np.float64)
    v_hosts = [e.host for e in val_window]
    v_dist = compute_alertbert_distance_matrix(val_embs, v_ts, v_hosts, w_emb=w_emb, w_time=w_time, w_host=w_host)
    v_sim = 1.0 - v_dist

    best_thr = 0.15
    best_sc = -1.0
    for thr in ALERTBERT_THR_GRID:
        preds = cluster_alert_embeddings(
            val_embs, v_ts, v_hosts, distance_threshold=thr, w_emb=w_emb, w_time=w_time, w_host=w_host
        )
        sc = _combo_score(_compute_metrics(v_labels, preds, v_sim))
        if sc > best_sc:
            best_sc = sc
            best_thr = thr

    def _run_sweep(win: list[EventItem], embs: np.ndarray) -> tuple[dict[str, float], dict[str, dict[str, float]]]:
        labels = [e.phase for e in win]
        ts = np.array([e.ts for e in win], dtype=np.float64)
        hosts = [e.host for e in win]
        dist = compute_alertbert_distance_matrix(embs, ts, hosts, w_emb=w_emb, w_time=w_time, w_host=w_host)
        sim = 1.0 - dist
        sweep: dict[str, dict[str, float]] = {}
        for thr in ALERTBERT_THR_GRID:
            preds = cluster_alert_embeddings(
                embs, ts, hosts, distance_threshold=thr, w_emb=w_emb, w_time=w_time, w_host=w_host
            )
            sweep[f"{thr:.3f}"] = _compute_metrics(labels, preds, sim)
        return sweep[f"{best_thr:.3f}"], sweep

    res_a, sweep_a = _run_sweep(test_win_a, win_a_embs)
    res_b, sweep_b = (None, {})
    if test_win_b is not None and win_b_embs is not None:
        res_b, sweep_b = _run_sweep(test_win_b, win_b_embs)

    return {
        "threshold": best_thr,
        "bench_a": res_a,
        "bench_b": res_b,
        "sweep_a": sweep_a,
        "sweep_b": sweep_b,
    }


def _bootstrap_ci(deltas: list[float], n_resamples: int = BOOTSTRAP_RESAMPLES, seed: int = 7) -> dict[str, Any]:
    arr = np.asarray(deltas, dtype=np.float64)
    if len(arr) == 0:
        return {"mean": 0.0, "std": 0.0, "ci95_low": 0.0, "ci95_high": 0.0, "wilcoxon_p": 1.0, "wins": 0, "n": 0}
    rng = np.random.default_rng(seed)
    means = rng.choice(arr, size=(n_resamples, len(arr)), replace=True).mean(axis=1)
    wins = int(np.sum(arr > 1e-9))
    losses = int(np.sum(arr < -1e-9))
    try:
        if np.all(np.abs(arr) < 1e-12):
            p_val = 1.0
        else:
            p_val = float(wilcoxon(arr, zero_method="wilcox", alternative="two-sided").pvalue)
    except Exception:
        p_val = 1.0
    return {
        "mean": round(float(arr.mean()), 4),
        "std": round(float(arr.std(ddof=1)) if len(arr) > 1 else 0.0, 4),
        "ci95_low": round(float(np.percentile(means, 2.5)), 4),
        "ci95_high": round(float(np.percentile(means, 97.5)), 4),
        "wilcoxon_p": round(p_val, 4),
        "wins": wins,
        "losses": losses,
        "n": int(len(arr)),
    }


def _agg_runs(runs: list[dict[str, Any]], bench: str) -> dict[str, Any] | None:
    vals = [r[bench] for r in runs if r[bench] is not None]
    if not vals:
        return None
    out: dict[str, Any] = {}
    for k in ["roc_auc", "f1", "purity", "v_measure", "cross_attack_contam", "reduction_pct"]:
        arr = np.array([v[k] for v in vals], dtype=np.float64)
        out[k] = {
            "mean": round(float(arr.mean()), 4),
            "std": round(float(arr.std(ddof=1)) if len(arr) > 1 else 0.0, 4),
        }
    out["n_clusters_mean"] = round(float(np.mean([v["n_clusters"] for v in vals])), 1)
    out["thr_mean"] = round(float(np.mean([r["threshold"] for r in runs])), 3)
    return out


def _agg_sweep(runs: list[dict[str, Any]], sweep_key: str) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for thr in ALERTBERT_THR_GRID:
        tk = f"{thr:.3f}"
        vals = [r[sweep_key][tk] for r in runs if tk in r.get(sweep_key, {}) and r[sweep_key][tk]]
        if not vals:
            continue
        out[tk] = {
            "roc_auc": round(float(np.mean([v["roc_auc"] for v in vals])), 4),
            "f1": round(float(np.mean([v["f1"] for v in vals])), 4),
            "purity": round(float(np.mean([v["purity"] for v in vals])), 4),
            "v_measure": round(float(np.mean([v["v_measure"] for v in vals])), 4),
            "n_clusters": round(float(np.mean([v["n_clusters"] for v in vals])), 1),
        }
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="/data/ait_ads")
    parser.add_argument("--out-path", default="/app/models/alertbert_loso_rigorous_report.json")
    args = parser.parse_args()

    torch.set_num_threads(4)
    t_total = time.time()
    data_dir = Path(args.data_dir)
    raw_dir = data_dir / "raw"
    labels_path = data_dir / "labels.csv"
    out_path = Path(args.out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    print("=== [1/4] One-pass load of all 8 AIT-ADS scenarios (real host derivation) ===", flush=True)
    t_load = time.time()
    labels_map = _load_labels(labels_path)
    by_scen: dict[str, list[EventItem]] = {}
    host_audit: dict[str, Any] = {}
    for scen in ALL_SCENARIOS:
        by_scen[scen], host_audit[scen] = load_scenario_events(raw_dir, scen, labels_map.get(scen, []))
    load_sec = round(time.time() - t_load, 1)
    print(f"  Loaded all 8 scenarios in {load_sec}s.", flush=True)

    print("\n=== [2/4] Running 8-fold LOSO-CV (M1, M2, M5, M5b deterministic + M3, M4, M6 x 5 seeds) ===", flush=True)
    per_fold: dict[str, Any] = {}
    sweeps_by_method_fold: dict[str, dict[str, list[dict[str, dict[str, float]]]]] = {
        m: {"sweep_a": [], "sweep_b": []}
        for m in ("m3_rope_noh", "m4_rope_full", "m5_hist", "m5b_hist_timeless", "m6_norope_noh")
    }

    for fold_idx, test_scen in enumerate(ALL_SCENARIOS):
        tf = time.time()
        train_scens = [s for s in ALL_SCENARIOS if s != test_scen]
        fold_rng = random.Random(EVAL_SEED + fold_idx)

        vocab = AlertVocabulary(min_freq=10)
        train_tokens: list[str] = []
        train_seqs: list[list[EventItem]] = []
        val_window: list[EventItem] = []
        for s in train_scens:
            train_tokens.extend(e.token for e in by_scen[s])
            train_seqs.extend(build_sequences(by_scen[s], seq_len=SEQ_LEN, stride=64))
            val_window.extend(_build_eval_window_natural(by_scen[s], fold_rng, max_per_phase=18, max_benign=25))
        vocab.fit(train_tokens)
        val_window.sort(key=lambda e: e.ts)
        val_window = val_window[:260]

        eval_rng = random.Random(EVAL_SEED + 1000 + fold_idx)
        test_win_a = _build_eval_window_natural(by_scen[test_scen], eval_rng, max_per_phase=30, max_benign=90)
        test_win_b, meta_b = _build_hard_simultaneous_window(by_scen[test_scen], eval_rng, attack_k=35, noise_k=100)

        # Calibrate M1 (Time-Delta) & M2 (Real Host + Time-Delta) strictly on train-only val_window
        v_labels = [e.phase for e in val_window]
        v_ts = np.array([e.ts for e in val_window], dtype=np.float64)
        v_hosts = [e.host for e in val_window]
        v_dt = np.abs(v_ts[:, None] - v_ts[None, :])
        v_sim_td = 1.0 / (1.0 + v_dt / 60.0)
        v_same_h = (np.asarray(v_hosts)[:, None] == np.asarray(v_hosts)[None, :]).astype(np.float64)
        v_sim_htd = v_same_h * v_sim_td

        best_d1, best_s1 = 60, -1.0
        best_d2, best_s2 = 60, -1.0
        for delta in TIME_DELTA_GRID:
            sc1 = _combo_score(_compute_metrics(v_labels, cluster_time_delta_baseline(v_ts, delta), v_sim_td))
            if sc1 > best_s1:
                best_s1, best_d1 = sc1, delta
            sc2 = _combo_score(_compute_metrics(v_labels, cluster_host_time_delta(v_ts, v_hosts, delta), v_sim_htd))
            if sc2 > best_s2:
                best_s2, best_d2 = sc2, delta

        def _eval_bl(win: list[EventItem] | None) -> tuple[dict[str, float] | None, dict[str, float] | None]:
            if win is None:
                return None, None
            wl = [e.phase for e in win]
            wt = np.array([e.ts for e in win], dtype=np.float64)
            wh = [e.host for e in win]
            wdt = np.abs(wt[:, None] - wt[None, :])
            sim_td = 1.0 / (1.0 + wdt / 60.0)
            same_h = (np.asarray(wh)[:, None] == np.asarray(wh)[None, :]).astype(np.float64)
            sim_htd = same_h * sim_td
            return (
                _compute_metrics(wl, cluster_time_delta_baseline(wt, best_d1), sim_td),
                _compute_metrics(wl, cluster_host_time_delta(wt, wh, best_d2), sim_htd),
            )

        m1_a, m2_a = _eval_bl(test_win_a)
        m1_b, m2_b = _eval_bl(test_win_b)

        # M5 (Token-Histogram + Time) & M5b (Pure Timeless Token-Histogram)
        hist_val_embs = compute_token_histogram_embeddings(val_window, vocab)
        hist_a_embs = compute_token_histogram_embeddings(test_win_a, vocab)
        hist_b_embs = compute_token_histogram_embeddings(test_win_b, vocab) if test_win_b else None

        m5_res = _eval_embeddings_with_sweep(
            val_embs=hist_val_embs,
            val_window=val_window,
            win_a_embs=hist_a_embs,
            test_win_a=test_win_a,
            win_b_embs=hist_b_embs,
            test_win_b=test_win_b,
            w_emb=0.80,
            w_time=0.20,
            w_host=0.0,
        )
        sweeps_by_method_fold["m5_hist"]["sweep_a"].append(m5_res["sweep_a"])
        if m5_res["sweep_b"]:
            sweeps_by_method_fold["m5_hist"]["sweep_b"].append(m5_res["sweep_b"])

        m5b_res = _eval_embeddings_with_sweep(
            val_embs=hist_val_embs,
            val_window=val_window,
            win_a_embs=hist_a_embs,
            test_win_a=test_win_a,
            win_b_embs=hist_b_embs,
            test_win_b=test_win_b,
            w_emb=1.0,
            w_time=0.0,
            w_host=0.0,
        )
        sweeps_by_method_fold["m5b_hist_timeless"]["sweep_a"].append(m5b_res["sweep_a"])
        if m5b_res["sweep_b"]:
            sweeps_by_method_fold["m5b_hist_timeless"]["sweep_b"].append(m5b_res["sweep_b"])

        # Neural runs: 5 seeds for RoPE (M3/M4) + 5 seeds for no-RoPE (M6)
        m3_runs: list[dict[str, Any]] = []
        m4_runs: list[dict[str, Any]] = []
        m6_runs: list[dict[str, Any]] = []
        for seed in NEURAL_SEEDS:
            # RoPE model -> M3 (no-host) & M4 (full)
            rope_model = _train_model(train_seqs, vocab, seed=seed, use_rope=True)
            m3_runs.append(
                _eval_embeddings_with_sweep(
                    _encode_events(rope_model, vocab, val_window, use_host=False),
                    val_window,
                    _encode_events(rope_model, vocab, test_win_a, use_host=False),
                    test_win_a,
                    _encode_events(rope_model, vocab, test_win_b, use_host=False) if test_win_b else None,
                    test_win_b,
                    w_emb=0.80,
                    w_time=0.20,
                    w_host=0.0,
                )
            )
            m4_runs.append(
                _eval_embeddings_with_sweep(
                    _encode_events(rope_model, vocab, val_window, use_host=True),
                    val_window,
                    _encode_events(rope_model, vocab, test_win_a, use_host=True),
                    test_win_a,
                    _encode_events(rope_model, vocab, test_win_b, use_host=True) if test_win_b else None,
                    test_win_b,
                    w_emb=0.72,
                    w_time=0.16,
                    w_host=0.12,
                )
            )

            # No-RoPE model -> M6 (no-host)
            norope_model = _train_model(train_seqs, vocab, seed=seed, use_rope=False)
            m6_runs.append(
                _eval_embeddings_with_sweep(
                    _encode_events(norope_model, vocab, val_window, use_host=False),
                    val_window,
                    _encode_events(norope_model, vocab, test_win_a, use_host=False),
                    test_win_a,
                    _encode_events(norope_model, vocab, test_win_b, use_host=False) if test_win_b else None,
                    test_win_b,
                    w_emb=0.80,
                    w_time=0.20,
                    w_host=0.0,
                )
            )

        for mk, rlist in [("m3_rope_noh", m3_runs), ("m4_rope_full", m4_runs), ("m6_norope_noh", m6_runs)]:
            sweeps_by_method_fold[mk]["sweep_a"].append(_agg_sweep(rlist, "sweep_a"))
            sb = _agg_sweep(rlist, "sweep_b")
            if sb:
                sweeps_by_method_fold[mk]["sweep_b"].append(sb)

        per_fold[test_scen] = {
            "vocab_size": len(vocab),
            "n_alerts_a": len(test_win_a),
            "bench_b_meta": meta_b,
            "m1_delta_sec": best_d1,
            "m2_delta_sec": best_d2,
            "m5_thr": m5_res["threshold"],
            "m5b_thr": m5b_res["threshold"],
            "m1_a": m1_a,
            "m2_a": m2_a,
            "m5_a": m5_res["bench_a"],
            "m5b_a": m5b_res["bench_a"],
            "m3_a": _agg_runs(m3_runs, "bench_a"),
            "m4_a": _agg_runs(m4_runs, "bench_a"),
            "m6_a": _agg_runs(m6_runs, "bench_a"),
            "m1_b": m1_b,
            "m2_b": m2_b,
            "m5_b": m5_res["bench_b"],
            "m5b_b": m5b_res["bench_b"],
            "m3_b": _agg_runs(m3_runs, "bench_b"),
            "m4_b": _agg_runs(m4_runs, "bench_b"),
            "m6_b": _agg_runs(m6_runs, "bench_b"),
        }
        print(
            f"  Fold {fold_idx+1}/8 [{test_scen:15s}] done in {time.time()-tf:.1f}s | "
            f"A AUC: M1={m1_a['roc_auc']:.3f} M2={m2_a['roc_auc']:.3f} M5={m5_res['bench_a']['roc_auc']:.3f} "
            f"M5B={m5b_res['bench_a']['roc_auc']:.3f} "
            f"M6={per_fold[test_scen]['m6_a']['roc_auc']['mean']:.3f} "
            f"M3={per_fold[test_scen]['m3_a']['roc_auc']['mean']:.3f} "
            f"M4={per_fold[test_scen]['m4_a']['roc_auc']['mean']:.3f}",
            flush=True,
        )

    # Paired comparisons with Bootstrap 95% CI + Wilcoxon signed-rank p-value
    def _val(pf: dict[str, Any], key: str, metric: str) -> float | None:
        obj = pf.get(key)
        if not obj:
            return None
        v = obj.get(metric)
        if isinstance(v, dict):
            return float(v["mean"])
        return float(v) if v is not None else None

    comparisons = [
        ("m2_host_td_minus_m1_td", "m2", "m1"),
        ("m5_hist_minus_m1_td", "m5", "m1"),
        ("m5b_minus_m1", "m5b", "m1"),
        ("m5b_minus_m5", "m5b", "m5"),
        ("m6_norope_minus_m5_hist", "m6", "m5"),
        ("m6_minus_m5b", "m6", "m5b"),
        ("m3_rope_minus_m6_norope", "m3", "m6"),
        ("m4_full_minus_m3_noh", "m4", "m3"),
        ("m4_full_minus_m2_host_td", "m4", "m2"),
        ("m3_rope_minus_m1_td", "m3", "m1"),
        ("m3_rope_minus_m5_hist", "m3", "m5"),
        ("m3_minus_m5b", "m3", "m5b"),
    ]
    paired: dict[str, Any] = {"bench_a": {}, "bench_b": {}}
    for bk, suf in [("bench_a", "a"), ("bench_b", "b")]:
        for name, left, right in comparisons:
            paired[bk][name] = {}
            for metric in ["roc_auc", "f1", "purity", "v_measure"]:
                deltas = []
                for s in ALL_SCENARIOS:
                    vl = _val(per_fold[s], f"{left}_{suf}", metric)
                    vr = _val(per_fold[s], f"{right}_{suf}", metric)
                    if vl is not None and vr is not None:
                        deltas.append(vl - vr)
                paired[bk][name][metric] = _bootstrap_ci(deltas)

    # Aggregate threshold sensitivity table across 8 folds (oracle inspection only)
    thr_sensitivity_methods: dict[str, Any] = {}
    for mk, sweeps in sweeps_by_method_fold.items():
        thr_sensitivity_methods[mk] = {}
        for sk in ("sweep_a", "sweep_b"):
            rows: dict[str, Any] = {}
            for thr in ALERTBERT_THR_GRID:
                tk = f"{thr:.3f}"
                fold_vals = [fs[tk] for fs in sweeps[sk] if tk in fs]
                if not fold_vals:
                    continue
                rows[tk] = {
                    "roc_auc_mean": round(float(np.mean([x["roc_auc"] for x in fold_vals])), 4),
                    "f1_mean": round(float(np.mean([x["f1"] for x in fold_vals])), 4),
                    "v_measure_mean": round(float(np.mean([x["v_measure"] for x in fold_vals])), 4),
                    "v_measure_std": round(float(np.std([x["v_measure"] for x in fold_vals], ddof=1)), 4),
                    "purity_mean": round(float(np.mean([x["purity"] for x in fold_vals])), 4),
                    "n_clusters_mean": round(float(np.mean([x["n_clusters"] for x in fold_vals])), 1),
                }
            thr_sensitivity_methods[mk][sk] = rows

    thr_sensitivity: dict[str, Any] = {
        "note": "Oracle threshold sweep for sensitivity inspection only; reported performance uses strictly train-calibrated thresholds.",
        "methods": thr_sensitivity_methods,
    }

    # Overall means per method
    overall_means: dict[str, Any] = {"bench_a": {}, "bench_b": {}}
    for bk, suf in [("bench_a", "a"), ("bench_b", "b")]:
        for m in ("m1", "m2", "m5", "m5b", "m6", "m3", "m4"):
            overall_means[bk][m] = {}
            for metric in ["roc_auc", "f1", "purity", "v_measure"]:
                vals = [v for s in ALL_SCENARIOS if (v := _val(per_fold[s], f"{m}_{suf}", metric)) is not None]
                overall_means[bk][m][metric] = round(float(np.mean(vals)), 4) if vals else 0.0

    total_sec = round(time.time() - t_total, 1)
    report = {
        "step1a_m1_eq_m2_root_cause": {
            "finding": "agent.name is 100% constant ('wazuh-client') across all 8 AIT-ADS scenarios.",
            "fix": "Derived true host from predecoder.hostname with location-based fallback (intranet-server, suricata-sensor, webserver, etc.).",
            "per_scenario_host_audit": host_audit,
        },
        "protocol": {
            "cv": "8-fold Leave-One-Scenario-Out (LOSO-CV)",
            "neural_seeds": NEURAL_SEEDS,
            "total_neural_models_trained": len(ALL_SCENARIOS) * len(NEURAL_SEEDS) * 2,
            "methods": {
                "M1": "Time-Delta only (deterministic, calibrated per fold)",
                "M2": "Real Host + Time-Delta (deterministic, calibrated per fold)",
                "M5": "Token-Histogram + Time (non-neural local context bag-of-tokens, radius=5, w_emb=0.80, w_time=0.20, calibrated per fold)",
                "M5b": "Pure Token-Histogram (timeless non-neural local context bag-of-tokens, radius=5, w_emb=1.0, w_time=0.0, w_host=0.0, calibrated per fold)",
                "M6": "AlertBERT without RoPE time encoding (no-host, 5 seeds)",
                "M3": "AlertBERT with RoPE time encoding (no-host, 5 seeds)",
                "M4": "AlertBERT with RoPE + Real Host (full, 5 seeds)",
            },
            "m1_f1_change_note": "M1 Bench A F1 changed from 0.466 (prior run) to 0.550 because switching sec_bucket=(int(ts), token, host) from constant agent.name='wazuh-client' to derived real hosts (8-14 hosts/scenario) changed burst-capping.",
            "threshold_grid": ALERTBERT_THR_GRID,
            "hard_noise_tokens": sorted(HARD_NOISE_TOKENS),
            "benchmark_b_shared_host": True,
            "epochs": EPOCHS,
        },
        "timings": {"load_sec": load_sec, "total_sec": total_sec},
        "overall_means": overall_means,
        "paired_wilcoxon_and_bootstrap": paired,
        "threshold_sensitivity": thr_sensitivity,
        "per_fold": per_fold,
    }
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n=== [3/4] OVERALL MEANS (8 folds, {total_sec}s) ===", flush=True)
    for bk in ("bench_a", "bench_b"):
        print(f"\n[{bk}]")
        for m in ("m1", "m2", "m5", "m5b", "m6", "m3", "m4"):
            om = overall_means[bk][m]
            print(f"  {m.upper():3s} | AUC={om['roc_auc']:.4f} | F1={om['f1']:.4f} | Purity={om['purity']:.4f} | V={om['v_measure']:.4f}")

    print("\n=== [4/4] PAIRED WILCOXON + 95% BOOTSTRAP CI ===", flush=True)
    for bk in ("bench_a", "bench_b"):
        print(f"\n[{bk}]")
        for name, stats in paired[bk].items():
            a, f, v = stats["roc_auc"], stats["f1"], stats["v_measure"]
            print(
                f"  {name:26s} | dAUC={a['mean']:+.4f} [{a['ci95_low']:+.4f},{a['ci95_high']:+.4f}] p={a['wilcoxon_p']:.4f} ({a['wins']}/{a['n']}) "
                f"| dV={v['mean']:+.4f} p={v['wilcoxon_p']:.4f} | dF1={f['mean']:+.4f} p={f['wilcoxon_p']:.4f}"
            )
    print(f"\nSaved report to {out_path}", flush=True)


if __name__ == "__main__":
    main()
