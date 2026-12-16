"""M2: 8-fold LOSO-CV LightGBM training, calibration, per-phase eval & TreeSHAP check.

===============================================================================
APPLIED TRAINING & EVALUATION STEPS (v1.0)
===============================================================================
1. Strict 8-Fold Leave-One-Scenario-Out CV (`random_seed = 42`):
   - Each fold holds out 1 unseen scenario as `test`, 1 as `val`, and trains on
     the remaining 6 scenarios (zero scenario overlap, FR-2.1.6).
2. Train-Only Categorical Encoding:
   - Category integer vocabularies are built solely from the `train` split;
     unseen categories in `val`/`test` map to `0` (`__UNK__`).
3. Tempered Phase-Balanced Sample Weights (`train` split only):
   - Uses `(n_benign / phase_count) ** 0.75` normalized so total attack weight
     equals total benign weight, clipped to `[0.05, 200.0]`, preventing flood
     phases (`dirb` = 63.7% of dataset) from drowning rare critical phases.
4. LightGBM + Platt Calibration + Threshold Selection:
   - `LGBMClassifier(n_estimators=500, learning_rate=0.05, num_leaves=31, ...)`
     with `early_stopping(40)` on `val`.
   - Raw `val` log-odds calibrated via `LogisticRegression` (Platt scaling);
     routing threshold `theta` selected on `val` by maximizing F1 in `[0.05, 0.95]`.
5. TreeSHAP Attribution Check (M3):
   - Verified `shap.TreeExplainer(model)` on Fold 0 flagged events (`2.048 ms/event`).

===============================================================================
AIT-ADS MULTI-STEP ATTACK PHASES (WHAT EACH PHASE MEANS)
===============================================================================
Each AIT-ADS scenario simulates a full multi-step cyber-attack chain (kill
chain) embedded in normal background user traffic. In binary classification,
all 10 phases below are labeled `derived_label = 1` (attack) and normal traffic
is `0` (benign), while per-phase recall is tracked separately so high-volume
scans (`dirb`) cannot hide missed critical attacks:
  1. `network_scans`        : Host & port discovery scans across the network.
  2. `service_scans`        : Open service and version enumeration (e.g., nmap).
  3. `dirb`                 : Web directory/file brute-force (1.69M alerts; 63.7%).
  4. `wpscan`               : WordPress vulnerability/plugin scanning.
  5. `webshell`             : Uploading & executing commands via a web shell.
  6. `cracking`             : Password/credential cracking & brute-force attempts.
  7. `reverse_shell`        : Spawning a remote reverse shell to the attacker.
  8. `privilege_escalation` : Escalating from standard user to root (e.g., sudo).
  9. `service_stop`         : Stopping system/security services.
 10. `dnsteal`              : Data exfiltration hidden inside DNS queries.

===============================================================================
OBSERVED BASELINE RESULTS (v1.0 — 8-Fold LOSO-CV Mean at Calibrated θ)
===============================================================================
- Aggregate Metrics : Precision=0.9962 | Recall=0.9373 | F1=0.9651 |
                      PR-AUC=0.9582    | ROC-AUC=0.9706 | FPR=0.0005
- Fixed θ=0.50 Mean : Precision=0.9980 | Recall=0.9366 | F1=0.9655
- CPU Throughput    : 672,777 events/sec (exceeds PR-4 target >= 1,000 ev/s)
- Top Gain Features : rule_id (32.29%), decoder_name (21.60%),
                      rule_firedtimes (9.57%), host_cnt_15m (7.43%),
                      location_type (5.08%), full_log_len (4.63%)

WHAT THE ML MODEL CATCHES WELL VS. WHAT IT MISSES
-------------------------------------------------------------------------------
- Strong (ML Path excels — high precision & ultra-low FPR):
  * Phases : `dirb` (99.87%), `wpscan` (99.69%),
             `privilege_escalation` (72.51%), `service_scans` (53.14%)
  * Sources: `wazuh` (Recall 99.24%, FPR 0.0003),
             `aminer` (Recall 99.18%, FPR 0.0247)
- Weak / Missed (drops below θ -> target for improvement & M4 NLP path):
  * Phases : `service_stop` (23.81%), `webshell` (17.36%),
             `reverse_shell` (7.32%), `cracking` (0.37%),
             `dnsteal` (0.00%), `network_scans` (0.00%)
  * Sources: `suricata` (Recall 2.94%, FPR 0.0001; 177 TP / 5,841 FN)

WHY & NEXT-STEP ARCHITECTURAL HYPOTHESIS (ML -> NLP DUAL-PATH SYNERGY)
-------------------------------------------------------------------------------
1. `time_label` Window Noise: Long phases (`dnsteal` 1h, `cracking` ~35m,
   `network_scans`) overlap heavily with benign background rules (Dovecot,
   ClamAV, Suricata TLS), so `time_label` marks identical normal events as
   attack=1 inside those windows; the model suppresses them to preserve precision.
2. Payload/Text-Driven Low-Volume Threats: `webshell`, `reverse_shell`, and
   Suricata DNS/HTTP alerts carry key malicious indicators inside command/URL/
   signature text rather than tabular burst counts.
3. Dual-Path Strategy: Keep the tabular ML path (`score >= θ`) focused on
   high-confidence detections (floods, rule bursts, host/behavioral anomalies),
   and route low-score events (`score < θ`) to **M4 NLP (ELECTRA)** to recover
   text-hidden attacks, alongside future `event_label`/feature refinements.
===============================================================================
"""

from __future__ import annotations

import json
import pathlib
import time
from collections import Counter
from typing import Any, Dict, List, Tuple

import lightgbm as lgb
import numpy as np
import pandas as pd
import shap
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml.m1_preprocess import CATEGORICAL_COLS, FEATURE_COLS, SCENARIOS

RANDOM_SEED = 42


def _encode_categoricals_train_only(
    df_train: pd.DataFrame,
    df_val: pd.DataFrame,
    df_test: pd.DataFrame,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Fit category vocabularies strictly on train; unseen categories map to 0 (__UNK__)."""
    x_tr = df_train[FEATURE_COLS].copy()
    x_va = df_val[FEATURE_COLS].copy()
    x_te = df_test[FEATURE_COLS].copy()

    for col in CATEGORICAL_COLS:
        uniq = sorted(x_tr[col].dropna().astype(str).unique().tolist())
        mapping = {val: idx + 1 for idx, val in enumerate(uniq)}
        for frame in (x_tr, x_va, x_te):
            frame[col] = frame[col].astype(str).map(mapping).fillna(0).astype(np.int32)
    return x_tr, x_va, x_te


def _compute_phase_balanced_weights(df_train: pd.DataFrame) -> np.ndarray:
    """Compute tempered phase-balanced sample weights strictly from training split."""
    y = df_train["derived_label"].to_numpy()
    phases = df_train["attack_phase"].astype(str).to_numpy()

    n_benign = int((y == 0).sum())
    weights = np.ones(len(df_train), dtype=np.float32)
    if n_benign == 0:
        return weights

    phase_counts = Counter(phases[y == 1])
    raw_phase_w = {}
    for ph, cnt in phase_counts.items():
        # Tempered inverse frequency prevents flood phases (dirb) from drowning rare phases
        raw_phase_w[ph] = (n_benign / max(1, cnt)) ** 0.75

    # Normalize so total attack weight equals total benign weight, with stability cap
    atk_mask = y == 1
    atk_raw = np.array([raw_phase_w[ph] for ph in phases[atk_mask]], dtype=np.float64)
    scale = n_benign / max(1.0, float(atk_raw.sum()))
    atk_w = np.clip(atk_raw * scale, 0.05, 200.0)
    weights[atk_mask] = atk_w.astype(np.float32)
    return weights


def _select_threshold(y_val: np.ndarray, p_val: np.ndarray) -> float:
    best_th = 0.50
    best_f1 = -1.0
    for th in np.linspace(0.05, 0.95, 91):
        pred = (p_val >= th).astype(np.int8)
        score = f1_score(y_val, pred, zero_division=0)
        if score > best_f1:
            best_f1 = score
            best_th = float(th)
    return round(best_th, 4)


def _compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> Dict[str, float]:
    pred = (probs >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
    }


def run_loso_cv(data_dir: pathlib.Path) -> Dict[str, Any]:
    parquet_path = data_dir / "processed" / "ait_ads_features_v1.parquet"
    models_dir = data_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    out_json = data_dir / "processed" / "lgbm_loso_results_v1.json"

    print(f"[M2] Loading {parquet_path} ...")
    df = pd.read_parquet(parquet_path)
    print(f"[M2] Loaded {len(df):,} rows across {df['scenario_id'].nunique()} scenarios.")

    fold_results: List[Dict[str, Any]] = []
    phase_totals: Counter = Counter()
    phase_detected: Counter = Counter()
    source_counts: Dict[str, Counter] = {s: Counter() for s in ("wazuh", "suricata", "aminer")}
    gain_accum = np.zeros(len(FEATURE_COLS), dtype=np.float64)
    shap_sample_info: Dict[str, Any] = {}

    for fold_idx, test_sc in enumerate(SCENARIOS):
        val_sc = SCENARIOS[(fold_idx + 1) % len(SCENARIOS)]
        train_scs = [s for s in SCENARIOS if s not in (test_sc, val_sc)]
        assert set(train_scs).isdisjoint({test_sc, val_sc})

        df_train = df[df["scenario_id"].isin(train_scs)]
        df_val = df[df["scenario_id"] == val_sc]
        df_test = df[df["scenario_id"] == test_sc]

        x_tr, x_va, x_te = _encode_categoricals_train_only(df_train, df_val, df_test)
        y_tr = df_train["derived_label"].to_numpy()
        y_va = df_val["derived_label"].to_numpy()
        y_te = df_test["derived_label"].to_numpy()
        w_tr = _compute_phase_balanced_weights(df_train)

        t_train = time.perf_counter()
        model = lgb.LGBMClassifier(
            n_estimators=500,
            learning_rate=0.05,
            num_leaves=31,
            min_child_samples=50,
            subsample=0.8,
            subsample_freq=1,
            colsample_bytree=0.8,
            random_state=RANDOM_SEED,
            n_jobs=-1,
            verbose=-1,
        )
        model.fit(
            x_tr,
            y_tr,
            sample_weight=w_tr,
            eval_set=[(x_va, y_va)],
            categorical_feature=CATEGORICAL_COLS,
            callbacks=[lgb.early_stopping(40, verbose=False)],
        )
        train_sec = time.perf_counter() - t_train

        # Platt calibration on validation raw log-odds
        val_raw = model.predict(x_va, raw_score=True)
        calibrator = LogisticRegression(random_state=RANDOM_SEED)
        calibrator.fit(val_raw.reshape(-1, 1), y_va)
        val_probs = calibrator.predict_proba(val_raw.reshape(-1, 1))[:, 1]
        cal_theta = _select_threshold(y_va, val_probs)

        t_infer = time.perf_counter()
        test_raw = model.predict(x_te, raw_score=True)
        test_probs = calibrator.predict_proba(test_raw.reshape(-1, 1))[:, 1]
        infer_sec = time.perf_counter() - t_infer
        throughput = len(df_test) / max(1e-6, infer_sec)

        metrics_cal = _compute_metrics(y_te, test_probs, cal_theta)
        metrics_050 = _compute_metrics(y_te, test_probs, 0.50)

        preds_cal = (test_probs >= cal_theta).astype(np.int8)
        test_phases = df_test["attack_phase"].astype(str).to_numpy()
        for ph, yt, yp in zip(test_phases, y_te, preds_cal):
            if yt == 1:
                phase_totals[ph] += 1
                if yp == 1:
                    phase_detected[ph] += 1

        test_sources = df_test["source_tool"].astype(str).to_numpy()
        for src, yt, yp in zip(test_sources, y_te, preds_cal):
            c = source_counts[src]
            if yt == 1 and yp == 1:
                c["tp"] += 1
            elif yt == 0 and yp == 1:
                c["fp"] += 1
            elif yt == 1 and yp == 0:
                c["fn"] += 1
            else:
                c["tn"] += 1

        gain_accum += model.booster_.feature_importance(importance_type="gain")

        if fold_idx == 0:
            ckpt_path = models_dir / "lgbm_v1_fold0.txt"
            model.booster_.save_model(str(ckpt_path))
            flagged_idx = np.where(preds_cal == 1)[0]
            if len(flagged_idx) > 0:
                sample_slice = x_te.iloc[flagged_idx[:100]]
                t_shap = time.perf_counter()
                explainer = shap.TreeExplainer(model)
                sv = explainer.shap_values(sample_slice)
                if isinstance(sv, list):
                    sv = sv[1]
                shap_ms = (time.perf_counter() - t_shap) * 1000.0 / len(sample_slice)
                top_pos = int(np.argmax(test_probs[flagged_idx[:100]]))
                row_sv = sv[top_pos]
                row_feats = sample_slice.iloc[top_pos]
                order = np.argsort(np.abs(row_sv))[::-1][:5]
                shap_sample_info = {
                    "avg_shap_ms_per_event": round(shap_ms, 3),
                    "sample_prob": round(float(test_probs[flagged_idx[top_pos]]), 4),
                    "sample_phase": str(test_phases[flagged_idx[top_pos]]),
                    "top5_attributions": [
                        {
                            "feature": FEATURE_COLS[idx],
                            "value": float(row_feats.iloc[idx]),
                            "shap_log_odds": round(float(row_sv[idx]), 4),
                        }
                        for idx in order
                    ],
                }

        fold_rec = {
            "fold": fold_idx,
            "test_scenario": test_sc,
            "val_scenario": val_sc,
            "best_iteration": int(model.best_iteration_ or model.n_estimators),
            "train_sec": round(train_sec, 2),
            "infer_throughput_ev_s": round(throughput, 0),
            "cal_theta": cal_theta,
            "metrics_cal_theta": metrics_cal,
            "metrics_theta_050": metrics_050,
        }
        fold_results.append(fold_rec)
        print(
            f"[Fold {fold_idx} test={test_sc:15s} val={val_sc:15s}] "
            f"θ={cal_theta:.2f} | P={metrics_cal['precision']:.3f} R={metrics_cal['recall']:.3f} "
            f"F1={metrics_cal['f1']:.3f} PR-AUC={metrics_cal['pr_auc']:.3f} ROC={metrics_cal['roc_auc']:.3f} "
            f"FPR={metrics_cal['fpr']:.3f} | {throughput:,.0f} ev/s"
        )

    mean_metrics = {
        k: round(float(np.mean([f["metrics_cal_theta"][k] for f in fold_results])), 4)
        for k in ("precision", "recall", "f1", "pr_auc", "roc_auc", "fpr")
    }
    mean_metrics_050 = {
        k: round(float(np.mean([f["metrics_theta_050"][k] for f in fold_results])), 4)
        for k in ("precision", "recall", "f1", "pr_auc", "roc_auc", "fpr")
    }
    mean_throughput = round(float(np.mean([f["infer_throughput_ev_s"] for f in fold_results])), 0)

    phase_recall = {}
    for ph, tot in phase_totals.most_common():
        det = phase_detected[ph]
        phase_recall[ph] = {
            "detected": int(det),
            "total": int(tot),
            "recall": round(det / tot, 4) if tot else 0.0,
        }

    source_breakdown = {}
    for src, c in source_counts.items():
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        source_breakdown[src] = {
            "recall": round(tp / max(1, tp + fn), 4),
            "fpr": round(fp / max(1, fp + tn), 4),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
        }

    total_gain = float(gain_accum.sum()) or 1.0
    top_features = [
        {"feature": FEATURE_COLS[i], "gain_pct": round(float(100.0 * gain_accum[i] / total_gain), 2)}
        for i in np.argsort(gain_accum)[::-1][:15]
    ]

    summary = {
        "random_seed": RANDOM_SEED,
        "folds": fold_results,
        "mean_cal_theta": mean_metrics,
        "mean_theta_050": mean_metrics_050,
        "mean_infer_throughput_ev_s": mean_throughput,
        "phase_recall": phase_recall,
        "source_breakdown": source_breakdown,
        "top_15_features_gain": top_features,
        "treeshap_check": shap_sample_info,
    }
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== 8-FOLD MEAN (Calibrated θ) ===")
    print(mean_metrics, f"avg_throughput={mean_throughput:,.0f} ev/s")
    print("=== 8-FOLD MEAN (Fixed θ=0.50) ===")
    print(mean_metrics_050)
    print("\n=== PER-PHASE RECALL (Aggregated Holdout Folds) ===")
    for ph, info in phase_recall.items():
        print(f"  {ph:22s}: {info['detected']:7d} / {info['total']:7d} ({100*info['recall']:6.2f}%)")
    print("\n=== SOURCE BREAKDOWN ===")
    for src, info in source_breakdown.items():
        print(f"  {src:10s}: recall={info['recall']:.4f} fpr={info['fpr']:.4f} (tp={info['tp']} fp={info['fp']} fn={info['fn']} tn={info['tn']})")
    print("\n=== TOP 15 FEATURES (GAIN %) ===")
    for item in top_features:
        print(f"  {item['feature']:28s}: {item['gain_pct']:5.2f}%")
    print("\n=== TREESHAP SANITY CHECK (Fold 0) ===")
    print(json.dumps(shap_sample_info, indent=2))
    return summary


if __name__ == "__main__":
    default_data = pathlib.Path(__file__).resolve().parents[2] / "data" / "ait_ads"
    run_loso_cv(default_data)
