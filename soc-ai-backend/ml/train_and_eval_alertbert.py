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
    PAD_TOKEN,
    UNK_TOKEN,
    AlertBERTModel,
    AlertVocabulary,
    cluster_alert_embeddings,
    cluster_time_delta_baseline,
    compute_alertbert_distance_matrix,
    hash_host_bucket,
    save_alertbert_checkpoint,
)
from app.semantic_tokens import map_aitads_record_to_token

TRAIN_SCENARIOS = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck"]
TEST_SCENARIOS = ["wheeler", "wilson"]

SEED = 42
SEQ_LEN = 128
BURST_CAP_PER_SEC = 2  # Collapse identical-token 1s bursts so rare phases stay visible.


@dataclass
class EventItem:
    ts: float
    token: str
    host: str
    phase: str  # "benign" or "<scenario>:<attack>"
    raw_phase: str  # "benign" or "<attack>"
    source: str
    desc: str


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
    max_events: int = 8000,
) -> list[EventItem]:
    """Streams scenario Wazuh JSONL, skips fast.log duplicates, collapses 1s identical bursts."""
    path = raw_dir / f"{scenario}_wazuh.json"
    items: list[EventItem] = []
    burst_counts: Counter[tuple[int, str, str]] = Counter()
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
            host = str((rec.get("agent") or {}).get("name") or "unknown")
            sec_bucket = (int(ts), token, host)
            if burst_counts[sec_bucket] >= BURST_CAP_PER_SEC:
                continue
            burst_counts[sec_bucket] += 1

            raw_phase = _assign_phase(ts, intervals)
            is_suri = "suricata" in token
            desc = str((rec.get("rule") or {}).get("description") or "")[:110]
            items.append(
                EventItem(
                    ts=ts,
                    token=token,
                    host=host,
                    phase=f"{scenario}:{raw_phase}" if raw_phase != "benign" else "benign",
                    raw_phase=raw_phase,
                    source="Suricata" if is_suri else "Wazuh",
                    desc=desc,
                )
            )

    items.sort(key=lambda e: e.ts)
    if len(items) > max_events:
        # Keep ALL non-benign events (up to max_events // 2) + uniformly sampled benign context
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

    print(
        f"  [{scenario:15s}] seen={total_seen:7d} skipped_fast={skipped_fast:6d} "
        f"kept={len(items):5d} attack={sum(1 for e in items if e.raw_phase != 'benign'):4d}"
    )
    return items


def build_sequences(events: list[EventItem], seq_len: int = SEQ_LEN, stride: int = 64) -> list[list[EventItem]]:
    seqs: list[list[EventItem]] = []
    if len(events) < 16:
        return seqs
    for start in range(0, len(events) - seq_len + 1, stride):
        seqs.append(events[start : start + seq_len])
    if len(events) >= 16 and (not seqs or len(events) % stride != 0):
        seqs.append(events[-seq_len:])
    return seqs


def _collate_mlm_batch(
    seqs: list[list[EventItem]],
    vocab: AlertVocabulary,
    rng: random.Random,
    target_ratio: float = 0.20,
    mask_ratio: float = 0.80,
    perturb_ratio: float = 0.10,
    host_drop_prob: float = 0.30,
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
        drop_host = rng.random() < host_drop_prob
        for i, ev in enumerate(seq):
            tid = vocab.encode(ev.token)
            token_ids[b, i] = tid
            rel_times[b, i] = min(16384.0, max(0.0, ev.ts - t0))
            host_ids[b, i] = 0 if drop_host else hash_host_bucket(ev.host)
            if tid > unk_id and rng.random() < target_ratio:
                labels[b, i] = tid
                p = rng.random()
                if p < mask_ratio:
                    token_ids[b, i] = mask_id
                elif p < mask_ratio + perturb_ratio:
                    token_ids[b, i] = rng.randint(len([PAD_TOKEN, MASK_TOKEN, UNK_TOKEN]), n_vocab - 1)

    return (
        torch.tensor(token_ids, dtype=torch.long),
        torch.tensor(rel_times, dtype=torch.float32),
        torch.tensor(host_ids, dtype=torch.long),
        torch.tensor(labels, dtype=torch.long),
    )


def _extract_event_embeddings(
    model: AlertBERTModel, vocab: AlertVocabulary, events: list[EventItem], chunk_size: int = 128
) -> np.ndarray:
    """Computes contextual embeddings for an arbitrarily long list of events via sliding chunks."""
    if not events:
        return np.zeros((0, model.d_model), dtype=np.float32)
    embs: list[np.ndarray] = []
    for start in range(0, len(events), chunk_size):
        chunk = events[start : start + chunk_size]
        t0 = chunk[0].ts
        tok = torch.tensor([[vocab.encode(e.token) for e in chunk]], dtype=torch.long)
        rt = torch.tensor([[min(16384.0, max(0.0, e.ts - t0)) for e in chunk]], dtype=torch.float32)
        hi = torch.tensor([[hash_host_bucket(e.host) for e in chunk]], dtype=torch.long)
        embs.append(model.encode(tok, rt, hi))
    return np.vstack(embs)


def _pairwise_metrics(
    labels_true: list[str],
    labels_pred: np.ndarray,
    sim_scores: np.ndarray,
) -> dict[str, float]:
    """Computes pairwise ROC-AUC, Precision, Recall, F1 + Purity, Homogeneity, V-Measure."""
    n = len(labels_true)
    if n < 3:
        return {}
    iu = np.triu_indices(n, k=1)
    lt = np.asarray(labels_true)
    y_true = (lt[iu[0]] == lt[iu[1]]).astype(np.int32)
    y_pred = (labels_pred[iu[0]] == labels_pred[iu[1]]).astype(np.int32)
    scores = sim_scores[iu]

    # ROC-AUC requires both classes present
    roc_auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.0
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    # Purity
    cluster_ids = np.unique(labels_pred)
    pure_sum = 0
    for cid in cluster_ids:
        idxs = np.where(labels_pred == cid)[0]
        top_cnt = Counter(labels_true[i] for i in idxs).most_common(1)[0][1]
        pure_sum += top_cnt
    purity = pure_sum / n

    # Cross-attack contamination: fraction of clusters containing >= 2 distinct non-benign attacks
    attack_clusters = 0
    contaminated_clusters = 0
    for cid in cluster_ids:
        idxs = np.where(labels_pred == cid)[0]
        distinct_attacks = {labels_true[i] for i in idxs if labels_true[i] != "benign"}
        if distinct_attacks:
            attack_clusters += 1
            if len(distinct_attacks) >= 2:
                contaminated_clusters += 1
    cross_attack_contam = (
        contaminated_clusters / attack_clusters if attack_clusters > 0 else 0.0
    )

    sizes = [int(np.sum(labels_pred == cid)) for cid in cluster_ids]
    singletons = sum(1 for s in sizes if s == 1)
    n_clusters = len(cluster_ids)
    reduction_pct = ((n - n_clusters) / n) * 100.0

    return {
        "n_alerts": int(n),
        "n_clusters": int(n_clusters),
        "alert_reduction_pct": round(reduction_pct, 2),
        "roc_auc": round(roc_auc, 4),
        "pairwise_precision": round(prec, 4),
        "pairwise_recall": round(rec, 4),
        "pairwise_f1": round(f1, 4),
        "purity": round(purity, 4),
        "homogeneity": round(float(homogeneity_score(labels_true, labels_pred)), 4),
        "completeness": round(float(completeness_score(labels_true, labels_pred)), 4),
        "v_measure": round(float(v_measure_score(labels_true, labels_pred)), 4),
        "cross_attack_contamination": round(cross_attack_contam, 4),
        "cluster_size_min": int(min(sizes)),
        "cluster_size_median": round(float(np.median(sizes)), 1),
        "cluster_size_max": int(max(sizes)),
        "singleton_pct": round((singletons / n_clusters) * 100.0, 1),
    }


def _build_eval_window_natural(events: list[EventItem], rng: random.Random, max_per_phase: int = 45) -> list[EventItem]:
    """Selects distinct attack phases + benign alerts from an unseen scenario in chronological order."""
    by_phase: dict[str, list[EventItem]] = {}
    for ev in events:
        by_phase.setdefault(ev.phase, []).append(ev)
    chosen: list[EventItem] = []
    for phase, p_items in by_phase.items():
        if phase == "benign":
            k = min(len(p_items), 90)
        else:
            k = min(len(p_items), max_per_phase)
        if len(p_items) > k:
            start = rng.randint(0, len(p_items) - k)
            chosen.extend(p_items[start : start + k])
        else:
            chosen.extend(p_items)
    chosen.sort(key=lambda e: e.ts)
    return chosen


def _build_simultaneous_noise_window(
    events_a: list[EventItem],
    events_b: list[EventItem],
    rng: random.Random,
    attack_k: int = 35,
    noise_k: int = 120,
) -> list[EventItem]:
    """
    AIT-ADS-A style stress test:
    Overlaps distinct attack phases from two UNSEEN test scenarios inside the exact same
    180-second window and injects extra benign background noise alerts.
    """
    base_ts = 1_700_000_000.0
    combined: list[EventItem] = []

    def _pick_attacks(evs: list[EventItem], tag: str) -> None:
        by_p: dict[str, list[EventItem]] = {}
        for e in evs:
            if e.raw_phase != "benign":
                by_p.setdefault(e.raw_phase, []).append(e)
        # Pick up to 2 most informative attack phases per scenario
        sorted_p = sorted(by_p.items(), key=lambda kv: -len(kv[1]))[:2]
        for raw_p, p_items in sorted_p:
            sub = p_items[:attack_k]
            span = max(1.0, sub[-1].ts - sub[0].ts)
            for idx, e in enumerate(sub):
                # Map into overlapping [0, 180s] window
                norm_t = (e.ts - sub[0].ts) / span
                new_ts = base_ts + norm_t * 180.0 + rng.uniform(-1.5, 1.5)
                combined.append(
                    EventItem(
                        ts=new_ts,
                        token=e.token,
                        host=f"{tag}-{e.host}",
                        phase=f"{tag}:{raw_p}",
                        raw_phase=raw_p,
                        source=e.source,
                        desc=e.desc,
                    )
                )

    _pick_attacks(events_a, "wheeler")
    _pick_attacks(events_b, "wilson")

    # Inject high benign background noise interleaved across the same 180s window
    benign_pool = [e for e in (events_a + events_b) if e.raw_phase == "benign"]
    if benign_pool:
        sampled = rng.sample(benign_pool, min(noise_k, len(benign_pool)))
        for e in sampled:
            new_ts = base_ts + rng.uniform(0.0, 180.0)
            combined.append(
                EventItem(
                    ts=new_ts,
                    token=e.token,
                    host=e.host,
                    phase="benign",
                    raw_phase="benign",
                    source=e.source,
                    desc=e.desc,
                )
            )

    combined.sort(key=lambda e: e.ts)
    return combined


def _evaluate_window(
    model: AlertBERTModel,
    vocab: AlertVocabulary,
    window: list[EventItem],
    alertbert_threshold: float,
    time_delta_sec: float = 15.0,
) -> dict[str, Any]:
    labels_true = [e.phase for e in window]
    ts = np.array([e.ts for e in window], dtype=np.float64)
    hosts = [e.host for e in window]

    # 1. Time-Delta Baseline
    td_preds = cluster_time_delta_baseline(ts, delta_threshold_sec=time_delta_sec)
    dt_mat = np.abs(ts[:, None] - ts[None, :])
    td_sim = 1.0 / (1.0 + dt_mat / 60.0)
    td_metrics = _pairwise_metrics(labels_true, td_preds, td_sim)

    # 2. AlertBERT (RoPE MLM + Agglomerative Clustering)
    embs = _extract_event_embeddings(model, vocab, window)
    ab_dist = compute_alertbert_distance_matrix(embs, ts, hosts)
    ab_sim = 1.0 - ab_dist
    ab_preds = cluster_alert_embeddings(
        embs, ts, hosts, distance_threshold=alertbert_threshold
    )
    ab_metrics = _pairwise_metrics(labels_true, ab_preds, ab_sim)

    # Sample 3 human-auditable clusters (largest non-singleton attack clusters)
    sample_clusters: list[dict[str, Any]] = []
    cluster_ids = sorted(
        np.unique(ab_preds),
        key=lambda cid: -int(np.sum(ab_preds == cid)),
    )
    for cid in cluster_ids[:3]:
        idxs = np.where(ab_preds == cid)[0]
        phase_counts = Counter(labels_true[i] for i in idxs)
        dom_phase, dom_cnt = phase_counts.most_common(1)[0]
        tok_counts = Counter(window[i].token for i in idxs).most_common(4)
        sample_clusters.append(
            {
                "cluster_id": int(cid),
                "size": int(len(idxs)),
                "dominant_true_phase": dom_phase,
                "purity_pct": round((dom_cnt / len(idxs)) * 100.0, 1),
                "phase_breakdown": dict(phase_counts),
                "top_tokens": dict(tok_counts),
                "example_desc": window[idxs[0]].desc,
            }
        )

    return {
        "time_delta_baseline": td_metrics,
        "alertbert": ab_metrics,
        "sample_clusters": sample_clusters,
    }


def _calibrate_threshold_on_train_val(
    model: AlertBERTModel,
    vocab: AlertVocabulary,
    val_events: list[EventItem],
) -> float:
    """Tunes distance_threshold strictly on held-out portion of TRAIN scenarios (never test!)."""
    labels_true = [e.phase for e in val_events]
    ts = np.array([e.ts for e in val_events], dtype=np.float64)
    hosts = [e.host for e in val_events]
    embs = _extract_event_embeddings(model, vocab, val_events)
    ab_dist = compute_alertbert_distance_matrix(embs, ts, hosts)
    ab_sim = 1.0 - ab_dist

    best_thr = 0.12
    best_score = -1.0
    for thr in [0.005, 0.01, 0.02, 0.03, 0.05, 0.07, 0.09, 0.11, 0.13, 0.15, 0.18, 0.22, 0.26, 0.30]:
        preds = cluster_alert_embeddings(embs, ts, hosts, distance_threshold=thr)
        m = _pairwise_metrics(labels_true, preds, ab_sim)
        score = m.get("pairwise_f1", 0.0) * 0.5 + m.get("v_measure", 0.0) * 0.5
        if score > best_score:
            best_score = score
            best_thr = thr
    print(f"  [calibration] train-val best threshold={best_thr:.3f} (combo score={best_score:.4f})")
    return best_thr


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="/data/ait_ads")
    parser.add_argument("--out-dir", default="/app/models")
    args = parser.parse_args()

    torch.set_num_threads(4)
    t_start = time.time()
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)

    data_dir = Path(args.data_dir)
    raw_dir = data_dir / "raw"
    labels_path = data_dir / "labels.csv"
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== [1/4] Loading AIT-ADS scenarios (fast.log duplicates skipped) ===")
    labels_map = _load_labels(labels_path)

    train_by_scen: dict[str, list[EventItem]] = {}
    for scen in TRAIN_SCENARIOS:
        train_by_scen[scen] = load_scenario_events(raw_dir, scen, labels_map.get(scen, []), max_events=7000)

    test_by_scen: dict[str, list[EventItem]] = {}
    for scen in TEST_SCENARIOS:
        test_by_scen[scen] = load_scenario_events(raw_dir, scen, labels_map.get(scen, []), max_events=7000)

    # Split one tail window from train scenarios strictly for threshold calibration (NOT test!)
    train_seqs: list[list[EventItem]] = []
    val_events_for_cal: list[EventItem] = []
    rng = random.Random(SEED)
    all_train_tokens: list[str] = []
    for scen, evs in train_by_scen.items():
        all_train_tokens.extend(e.token for e in evs)
        train_seqs.extend(build_sequences(evs, seq_len=SEQ_LEN, stride=64))
        val_events_for_cal.extend(_build_eval_window_natural(evs, rng, max_per_phase=25))

    print("\n=== [2/4] Building Train-only Vocabulary & Training AlertBERT (CPU) ===")
    vocab = AlertVocabulary(min_freq=10)
    vocab.fit(all_train_tokens)
    print(f"  Train-only vocab size: {len(vocab)} (tokens: {vocab.itos[:15]}...)")

    model = AlertBERTModel(
        vocab_size=len(vocab),
        d_model=32,
        n_heads=2,
        num_layers=2,
        ff_mult=4,
        max_host_buckets=64,
        dropout=0.1,
    )
    class_weights = vocab.get_class_weights(temperature=0.45)
    criterion = nn.CrossEntropyLoss(weight=class_weights, ignore_index=-100)
    optimizer = torch.optim.AdamW(model.parameters(), lr=4e-3, weight_decay=0.02)

    epochs = 12
    batch_size = 24
    steps_per_epoch = max(1, math.ceil(len(train_seqs) / batch_size))
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs * steps_per_epoch)

    print(f"  Training sequences: {len(train_seqs)} | epochs={epochs} | batch_size={batch_size}")
    epoch_losses: list[float] = []
    for ep in range(1, epochs + 1):
        model.train()
        rng.shuffle(train_seqs)
        total_loss = 0.0
        total_batches = 0
        for i in range(0, len(train_seqs), batch_size):
            batch_seqs = train_seqs[i : i + batch_size]
            tok, rt, hi, lbl = _collate_mlm_batch(batch_seqs, vocab, rng)
            if int((lbl != -100).sum().item()) == 0:
                continue
            optimizer.zero_grad()
            logits = model(tok, rt, hi)
            loss = criterion(logits.view(-1, logits.size(-1)), lbl.view(-1))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            total_loss += float(loss.item())
            total_batches += 1
        avg_loss = total_loss / max(1, total_batches)
        epoch_losses.append(round(avg_loss, 4))
        if ep in (1, 3, 6, 9, 12):
            print(f"  Epoch {ep:2d}/{epochs} | MLM loss={avg_loss:.4f}")

    # Calibrate threshold strictly on train validation slice (NEVER on wheeler/wilson!)
    val_events_for_cal.sort(key=lambda e: e.ts)
    best_thr = _calibrate_threshold_on_train_val(model, vocab, val_events_for_cal[:260])

    print("\n=== [3/4] 4-Red-Flag Audit on UNSEEN Test Scenarios (wheeler, wilson) ===")
    # Also ensure we sample diverse attack phases (not just dirb/dnsteal)
    eval_rng = random.Random(SEED + 99)
    win_wheeler = _build_eval_window_natural(test_by_scen["wheeler"], eval_rng, max_per_phase=30)
    res_a_wheeler = _evaluate_window(model, vocab, win_wheeler, alertbert_threshold=best_thr, time_delta_sec=15.0)
    win_wilson = _build_eval_window_natural(test_by_scen["wilson"], eval_rng, max_per_phase=30)
    res_a_wilson = _evaluate_window(model, vocab, win_wilson, alertbert_threshold=best_thr, time_delta_sec=15.0)

    # Benchmark B: AIT-ADS-A Style Stress Test (Simultaneous Overlapping Attacks + High Noise)
    win_stress = _build_simultaneous_noise_window(
        test_by_scen["wheeler"], test_by_scen["wilson"], eval_rng, attack_k=35, noise_k=120
    )
    res_b_stress = _evaluate_window(model, vocab, win_stress, alertbert_threshold=best_thr, time_delta_sec=15.0)

    # Save artifacts
    clustering_params = {
        "distance_threshold": best_thr,
        "w_emb": 0.72,
        "w_time": 0.16,
        "w_host": 0.12,
        "max_time_gap_sec": 1800.0,
    }
    save_alertbert_checkpoint(model, vocab, out_dir, clustering_params)

    elapsed = round(time.time() - t_start, 1)
    report = {
        "model": "AlertBERT (RoPE Time Encoding + MLM + Agglomerative Clustering)",
        "train_scenarios": TRAIN_SCENARIOS,
        "test_scenarios_unseen": TEST_SCENARIOS,
        "cam_lds_used": False,
        "cam_lds_reason": "Reserved for LLM log interpretation & MITRE ATT&CK evaluation (no benign baseline for grouping).",
        "vocab_size": len(vocab),
        "d_model": model.d_model,
        "n_heads": model.n_heads,
        "num_layers": model.num_layers,
        "epochs": epochs,
        "epoch_losses": epoch_losses,
        "clustering_params": clustering_params,
        "training_seconds": elapsed,
        "benchmark_a_unseen_wheeler": res_a_wheeler,
        "benchmark_a_unseen_wilson": res_a_wilson,
        "benchmark_b_simultaneous_high_noise": res_b_stress,
    }
    (out_dir / "alertbert_eval_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print("\n=== [4/4] SUMMARY: Time-Delta Baseline vs AlertBERT ===")
    for name, res in [
        ("Benchmark A - Unseen wheeler", res_a_wheeler),
        ("Benchmark A - Unseen wilson", res_a_wilson),
        ("Benchmark B - AIT-ADS-A Simultaneous + High Noise", res_b_stress),
    ]:
        td = res["time_delta_baseline"]
        ab = res["alertbert"]
        print(f"\n[{name}]")
        print(
            f"  Time-Delta : clusters={td['n_clusters']:3d} red={td['alert_reduction_pct']:5.1f}% "
            f"AUC={td['roc_auc']:.4f} P={td['pairwise_precision']:.4f} R={td['pairwise_recall']:.4f} "
            f"F1={td['pairwise_f1']:.4f} Purity={td['purity']:.4f} V={td['v_measure']:.4f} "
            f"CrossAtk={td['cross_attack_contamination']:.4f}"
        )
        print(
            f"  AlertBERT  : clusters={ab['n_clusters']:3d} red={ab['alert_reduction_pct']:5.1f}% "
            f"AUC={ab['roc_auc']:.4f} P={ab['pairwise_precision']:.4f} R={ab['pairwise_recall']:.4f} "
            f"F1={ab['pairwise_f1']:.4f} Purity={ab['purity']:.4f} V={ab['v_measure']:.4f} "
            f"CrossAtk={ab['cross_attack_contamination']:.4f}"
        )
        print("  Sample clusters (human inspection):")
        for sc in res["sample_clusters"]:
            print(
                f"    - C{sc['cluster_id']}: size={sc['size']}, dom={sc['dominant_true_phase']} "
                f"(purity={sc['purity_pct']}%), tokens={sc['top_tokens']}"
            )

    print(f"\nSaved AlertBERT artifacts to {out_dir} in {elapsed}s.")


if __name__ == "__main__":
    main()
