"""M2: 8-fold LOSO-CV LightGBM training, calibration, per-phase eval & TreeSHAP check.

===============================================================================
APPLIED TRAINING & EVALUATION STEPS (v2.0)
===============================================================================
1. Strict 8-Fold Leave-One-Scenario-Out CV (`random_seed = 42`):
   - Each fold holds out 1 unseen scenario as `test`, 1 as `val`, and trains on
     the remaining 6 scenarios (zero scenario overlap, FR-2.1.6).
2. Train-Only Categorical Encoding + Frequency Encoding (v2.0):
   - Category integer vocabularies are built solely from `train`; unseen
     categories in `val`/`test` map to `0` (`__UNK__`).
   - v2.0 adds train-only `log1p` frequency features (`rule_id_freq_log`,
     `decoder_name_freq_log`, `primary_group_freq_log`) computed strictly from
     `train` counts (zero leakage).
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
   - Verified `shap.TreeExplainer(model)` on Fold 0 flagged events.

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
OBSERVED RESULTS & v1.0 -> v2.0 COMPARISON (8-Fold LOSO-CV Mean, Calibrated θ)
===============================================================================
- Aggregate Metrics (v1.0 [32 feats] -> v2.0 [51 feats]):
  * Precision : 0.9962 -> 0.9976 (+0.0014)
  * Recall    : 0.9373 -> 0.9389 (+0.0016)
  * F1        : 0.9651 -> 0.9666 (+0.0015)
  * PR-AUC    : 0.9582 -> 0.9596 (+0.0014)
  * ROC-AUC   : 0.9706 -> 0.9733 (+0.0027)
  * FPR       : 0.0005 -> 0.0004 (-0.0001)
  * CPU Speed : 606,443 events/sec (exceeds PR-4 >= 1,000 ev/s by >600x)

- Per-Phase Recall (v1.0 -> v2.0):
  * Strong (ML Path):
      dirb                 : 99.87% -> 99.88% (+0.01%)
      wpscan               : 99.69% -> 99.71% (+0.02%)
      privilege_escalation : 72.51% -> 72.51% ( 0.00%)
      service_scans        : 53.14% -> 60.03% (+6.89%)
  * Weak / Missed (target for M4 NLP & label refinement):
      service_stop         : 23.81% -> 28.57% (+4.76%)
      webshell             : 17.36% -> 19.01% (+1.65%)
      reverse_shell        :  7.32% ->  7.32% ( 0.00%)
      cracking             :  0.37% ->  0.56% (+0.19%)
      dnsteal              :  0.00% ->  0.00% ( 0.00%)
      network_scans        :  0.00% ->  0.00% ( 0.00%)

- Source Breakdown (v1.0 -> v2.0):
  * wazuh    : recall 0.9924 -> 0.9925 | fpr 0.0003 -> 0.0002
  * suricata : recall 0.0294 -> 0.0369 | fpr 0.0001 -> 0.0002
  * aminer   : recall 0.9918 -> 0.9933 | fpr 0.0247 -> 0.0256

- Top v2.0 Features in Global Top-15 Gain:
  `host_burst_ratio_5m_15m` (3.93%), `src_ip_cnt_5m` (2.56%),
  `host_burst_ratio_1m_15m` (2.43%), `full_log_entropy` (1.02%),
  `src_ip_unique_hosts_5m` (1.00%), `dns_query_len` (0.98%).

- Why `dnsteal` & `network_scans` Remain 0% Under `time_label`:
  Raw inspection of `fox` confirmed >95% of alerts inside long `dnsteal` (1h)
  and `network_scans` windows are benign background rules (`Dovecot`,
  `ClamAV`, `Suricata TLS`). Preserving ultra-low FPR (0.0004) requires
  suppressing those benign rules; low-score (`score < θ`) text/payload events
  are designed to route to M4 NLP (TF-IDF / Frozen ELECTRA).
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
FREQ_ENCODE_COLS = ["rule_id", "decoder_name", "primary_group"]
ALL_MODEL_COLS = FEATURE_COLS + [f"{c}_freq_log" for c in FREQ_ENCODE_COLS]


def _encode_categoricals_and_freq_train_only(
    df_train: pd.DataFrame,
    df_val: pd.DataFrame,
    df_test: pd.DataFrame,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Fit category vocabs & frequency encodings strictly on train (zero leakage)."""
    x_tr = df_train[FEATURE_COLS].copy()
    x_va = df_val[FEATURE_COLS].copy()
    x_te = df_test[FEATURE_COLS].copy()

    n_train = max(1, len(x_tr))
    for col in FREQ_ENCODE_COLS:
        tr_str = x_tr[col].astype(str)
        counts = tr_str.value_counts()
        freq_map = {k: float(np.log1p(v / n_train * 1e6)) for k, v in counts.items()}
        fname = f"{col}_freq_log"
        for frame in (x_tr, x_va, x_te):
            frame[fname] = frame[col].astype(str).map(freq_map).fillna(0.0).astype(np.float32)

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
    raw_phase_w = {ph: (n_benign / max(1, cnt)) ** 0.75 for ph, cnt in phase_counts.items()}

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


def _print_comparison(v1_path: pathlib.Path, v2_summary: Dict[str, Any]) -> None:
    if not v1_path.exists():
        return
    v1 = json.loads(v1_path.read_text(encoding="utf-8"))
    print("\n================ v1.0 vs v2.0 COMPARISON ================")
    for metric in ("precision", "recall", "f1", "pr_auc", "roc_auc", "fpr"):
        m1 = v1["mean_cal_theta"][metric]
        m2 = v2_summary["mean_cal_theta"][metric]
        print(f"  {metric:10s}: v1={m1:.4f} -> v2={m2:.4f} (delta={m2 - m1:+.4f})")
    print("--- Per-Phase Recall (v1 -> v2) ---")
    for ph, info2 in v2_summary["phase_recall"].items():
        r1 = v1["phase_recall"].get(ph, {}).get("recall", 0.0)
        r2 = info2["recall"]
        print(f"  {ph:22s}: v1={100*r1:6.2f}% -> v2={100*r2:6.2f}% ({100*(r2-r1):+6.2f}%)")
    print("--- Source Recall & FPR (v1 -> v2) ---")
    for src, info2 in v2_summary["source_breakdown"].items():
        s1 = v1["source_breakdown"].get(src, {})
        print(
            f"  {src:10s}: recall {s1.get('recall',0):.4f}->{info2['recall']:.4f} | "
            f"fpr {s1.get('fpr',0):.4f}->{info2['fpr']:.4f}"
        )


def run_loso_cv(data_dir: pathlib.Path) -> Dict[str, Any]:
    parquet_path = data_dir / "processed" / "ait_ads_features_v2.parquet"
    models_dir = data_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    out_json = data_dir / "processed" / "lgbm_loso_results_v2.json"

    print(f"[M2 v2] Loading {parquet_path} ...")
    df = pd.read_parquet(parquet_path)
    print(f"[M2 v2] Loaded {len(df):,} rows across {df['scenario_id'].nunique()} scenarios ({len(ALL_MODEL_COLS)} model features).")

    fold_results: List[Dict[str, Any]] = []
    phase_totals: Counter = Counter()
    phase_detected: Counter = Counter()
    source_counts: Dict[str, Counter] = {s: Counter() for s in ("wazuh", "suricata", "aminer")}
    gain_accum = np.zeros(len(ALL_MODEL_COLS), dtype=np.float64)
    shap_sample_info: Dict[str, Any] = {}

    for fold_idx, test_sc in enumerate(SCENARIOS):
        val_sc = SCENARIOS[(fold_idx + 1) % len(SCENARIOS)]
        train_scs = [s for s in SCENARIOS if s not in (test_sc, val_sc)]
        assert set(train_scs).isdisjoint({test_sc, val_sc})

        df_train = df[df["scenario_id"].isin(train_scs)]
        df_val = df[df["scenario_id"] == val_sc]
        df_test = df[df["scenario_id"] == test_sc]

        x_tr, x_va, x_te = _encode_categoricals_and_freq_train_only(df_train, df_val, df_test)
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
            ckpt_path = models_dir / "lgbm_v2_fold0.txt"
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
                            "feature": ALL_MODEL_COLS[idx],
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
        {"feature": ALL_MODEL_COLS[i], "gain_pct": round(float(100.0 * gain_accum[i] / total_gain), 2)}
        for i in np.argsort(gain_accum)[::-1][:15]
    ]

    summary = {
        "version": "v2.0",
        "random_seed": RANDOM_SEED,
        "num_features": len(ALL_MODEL_COLS),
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

    print("\n=== 8-FOLD MEAN v2.0 (Calibrated θ) ===")
    print(mean_metrics, f"avg_throughput={mean_throughput:,.0f} ev/s")
    print("\n=== TOP 15 FEATURES v2.0 (GAIN %) ===")
    for item in top_features:
        print(f"  {item['feature']:30s}: {item['gain_pct']:5.2f}%")

    _print_comparison(data_dir / "processed" / "lgbm_loso_results_v1.json", summary)
    return summary


if __name__ == "__main__":
    default_data = pathlib.Path(__file__).resolve().parents[2] / "data" / "ait_ads"
    run_loso_cv(default_data)
