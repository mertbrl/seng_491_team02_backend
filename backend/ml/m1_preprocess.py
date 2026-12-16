"""M1: Leak-free AIT-ADS streaming preprocessing & causal rolling feature engineering.

===============================================================================
APPLIED PREPROCESSING STEPS (v1.0)
===============================================================================
1. Source Separation (Wazuh vs. Nested Suricata vs. AMiner):
   - Reads `<scenario>_wazuh.json` and `<scenario>_aminer.json` across all 8
     AIT-ADS scenarios (`fox`, `harrison`, `russellmitchell`, `santos`, `shaw`,
     `wardbeck`, `wheeler`, `wilson`).
   - Splits nested Suricata alerts (`rule.description` starting with
     `"Suricata: "`) from native Wazuh alerts into distinct `source_tool`
     streams (`wazuh`, `suricata`, `aminer`).
2. Chronological Ordering & UTC Normalization:
   - Parses `@timestamp` / `data.timestamp` (Wazuh/Suricata) and
     `LogData.DetectionTimestamp[-1]` (AMiner) to UTC epoch seconds and sorts
     strictly chronologically per scenario before computing sliding windows.
3. Strict Leakage Exclusions:
   - Excludes `host_key`, `agent.ip`, `src_ip`, `dest_ip`, absolute `ts_epoch`,
     `scenario_id`, and `rule.mitre` from `FEATURE_COLS` to prevent scenario
     memorization and target leakage.
4. Versioned Tabular Feature Set (`FEATURE_COLS`, 32 features):
   - Categorical (8): `source_tool`, `rule_id` (`wazuh:<id>`, `sid:<id>`,
     `aminer:<type>`), `decoder_name`, `program_name`, `primary_group`,
     `location_type` (normalized basename), `proto`, `app_proto`.
   - Static Numeric & Scale-Aligned (17): `wazuh_rule_level` (0..15),
     `rule_firedtimes`, `suricata_severity_inv` (`4 - int(severity)` so higher
     = more severe, matching Wazuh direction), `has_full_log`, `full_log_len`,
     `rule_groups_count`, `src_port_bucket`, `dest_port_bucket`,
     `dest_port_special`, `http_status`, `flow_bytes_toserver`,
     `flow_bytes_toclient`, `flow_pkts_toserver`, `flow_pkts_toclient`,
     `aminer_affected_paths_cnt`, `has_src_ip`, `has_command_or_url`.
   - Causal Backward-Looking Rolling Features (7, O(N) deques per host):
     `delta_t_host_sec` (capped 3600s), `host_cnt_1m`, `host_cnt_5m`,
     `host_cnt_15m`, `host_unique_rules_5m`, `host_unique_sources_5m`
     (cross-IDS overlap), `rule_cnt_host_5m`.
5. Ground-Truth Interval Labeling:
   - Derives `attack_phase` and binary `derived_label` (`0=benign`, `1=attack`)
     from official Zenodo `labels.csv` (`time_label` attack-phase windows).
     Note: `time_label` windows also include background benign traffic during
     long phases (e.g., `dnsteal`, `cracking`, `network_scans`).

OBSERVED RUN STATS (v1.0 on full AIT-ADS)
-------------------------------------------------------------------------------
- Total rows processed : 2,655,821 (Wazuh: 2,293,628 | Suricata: 306,635 | AMiner: 55,558)
- Elapsed & throughput : 50.19s (52,919 events/sec)
- Output artifact      : data/ait_ads/processed/ait_ads_features_v1.parquet (43.48 MB)
===============================================================================
"""

from __future__ import annotations

import csv
import json
import math
import os
import pathlib
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

SCENARIOS = [
    "fox",
    "harrison",
    "russellmitchell",
    "santos",
    "shaw",
    "wardbeck",
    "wheeler",
    "wilson",
]

SPECIAL_PORTS = {21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 8080, 8443}

CATEGORICAL_COLS = [
    "source_tool",
    "rule_id",
    "decoder_name",
    "program_name",
    "primary_group",
    "location_type",
    "proto",
    "app_proto",
]

NUMERIC_COLS = [
    "wazuh_rule_level",
    "rule_firedtimes",
    "suricata_severity_inv",
    "has_full_log",
    "full_log_len",
    "rule_groups_count",
    "src_port_bucket",
    "dest_port_bucket",
    "dest_port_special",
    "http_status",
    "flow_bytes_toserver",
    "flow_bytes_toclient",
    "flow_pkts_toserver",
    "flow_pkts_toclient",
    "aminer_affected_paths_cnt",
    "has_src_ip",
    "has_command_or_url",
    "delta_t_host_sec",
    "host_cnt_1m",
    "host_cnt_5m",
    "host_cnt_15m",
    "host_unique_rules_5m",
    "host_unique_sources_5m",
    "rule_cnt_host_5m",
]

FEATURE_COLS = CATEGORICAL_COLS + NUMERIC_COLS


def _parse_iso_utc(ts_str: str) -> float:
    ts = ts_str.strip()
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    elif len(ts) > 5 and (ts[-5] in "+-") and ts[-3] != ":":
        ts = ts[:-2] + ":" + ts[-2:]
    return datetime.fromisoformat(ts).timestamp()


def _safe_float(val: Any) -> float:
    if val is None or val == "":
        return math.nan
    try:
        return float(val)
    except (TypeError, ValueError):
        return math.nan


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _port_bucket(port: Optional[int]) -> float:
    if port is None or port < 0:
        return math.nan
    if port <= 1023:
        return 0.0
    if port <= 49151:
        return 1.0
    return 2.0


def _normalize_location(loc: str) -> str:
    if not loc:
        return "unknown"
    base = os.path.basename(loc.strip())
    if base.endswith("-access.log"):
        return "apache-access.log"
    if base.endswith("-error.log"):
        return "apache-error.log"
    return base or "unknown"


def _load_intervals(labels_csv: pathlib.Path) -> Dict[str, List[Tuple[str, float, float]]]:
    intervals: Dict[str, List[Tuple[str, float, float]]] = defaultdict(list)
    with open(labels_csv, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            intervals[row["scenario"]].append((row["attack"], float(row["start"]), float(row["end"])))
    return intervals


def _get_phase(sc_intervals: List[Tuple[str, float, float]], epoch: float) -> str:
    for phase_name, start, end in sc_intervals:
        if start <= epoch < end:
            return phase_name
    return "benign"


def _parse_wazuh_or_suricata(j: Dict[str, Any]) -> Tuple[float, str, Dict[str, Any]]:
    rule = j.get("rule") or {}
    desc = rule.get("description") or ""
    is_suri = desc.startswith("Suricata: ")
    source_tool = "suricata" if is_suri else "wazuh"

    data = j.get("data") if isinstance(j.get("data"), dict) else {}
    ts_str = j.get("@timestamp") or data.get("timestamp")
    ts_epoch = _parse_iso_utc(ts_str) if ts_str else 0.0

    agent = j.get("agent") if isinstance(j.get("agent"), dict) else {}
    host_key = str(agent.get("ip") or agent.get("name") or "unknown_host")

    decoder = j.get("decoder") if isinstance(j.get("decoder"), dict) else {}
    predecoder = j.get("predecoder") if isinstance(j.get("predecoder"), dict) else {}
    groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
    full_log = j.get("full_log") or ""

    if is_suri:
        alert_obj = data.get("alert") if isinstance(data.get("alert"), dict) else {}
        http_obj = data.get("http") if isinstance(data.get("http"), dict) else {}
        flow_obj = data.get("flow") if isinstance(data.get("flow"), dict) else {}

        rule_id = f"sid:{alert_obj.get('signature_id', 'unknown')}"
        sev_int = _safe_int(alert_obj.get("severity"))
        suricata_severity_inv = float(4 - sev_int) if sev_int in (1, 2, 3) else math.nan
        src_port = _safe_int(data.get("src_port"))
        dest_port = _safe_int(data.get("dest_port"))
        http_status_raw = _safe_int(http_obj.get("status"))
        http_status = float(http_status_raw) if http_status_raw is not None and 100 <= http_status_raw <= 599 else math.nan
        proto = str(data.get("proto") or "unknown").upper()
        app_proto = str(data.get("app_proto") or "unknown").lower()
        flow_bts = _safe_float(flow_obj.get("bytes_toserver"))
        flow_btc = _safe_float(flow_obj.get("bytes_toclient"))
        flow_pts = _safe_float(flow_obj.get("pkts_toserver"))
        flow_ptc = _safe_float(flow_obj.get("pkts_toclient"))
        has_src_ip = 1.0 if data.get("src_ip") else 0.0
        has_cmd_url = 1.0 if http_obj.get("url") else 0.0
    else:
        rule_id = f"wazuh:{rule.get('id', 'unknown')}"
        suricata_severity_inv = math.nan
        src_port = _safe_int(data.get("srcport"))
        dest_port = _safe_int(data.get("dstport"))
        # Wazuh Apache decoder stores HTTP status code in data.id
        id_int = _safe_int(data.get("id"))
        http_status = float(id_int) if id_int is not None and 100 <= id_int <= 599 else math.nan
        proto = str(data.get("protocol") or "none").upper()
        app_proto = "none"
        flow_bts = math.nan
        flow_btc = math.nan
        flow_pts = math.nan
        flow_ptc = math.nan
        has_src_ip = 1.0 if data.get("srcip") else 0.0
        has_cmd_url = 1.0 if (data.get("command") or data.get("url")) else 0.0

    rec = {
        "source_tool": source_tool,
        "rule_id": rule_id,
        "decoder_name": str(decoder.get("name") or "unknown"),
        "program_name": str(predecoder.get("program_name") or "none"),
        "primary_group": str(groups[0]) if groups else "none",
        "location_type": _normalize_location(str(j.get("location") or "")),
        "proto": proto,
        "app_proto": app_proto,
        "wazuh_rule_level": _safe_float(rule.get("level")),
        "rule_firedtimes": _safe_float(rule.get("firedtimes")),
        "suricata_severity_inv": suricata_severity_inv,
        "has_full_log": 1.0 if full_log else 0.0,
        "full_log_len": float(len(full_log)),
        "rule_groups_count": float(len(groups)),
        "src_port_bucket": _port_bucket(src_port),
        "dest_port_bucket": _port_bucket(dest_port),
        "dest_port_special": 1.0 if (dest_port is not None and dest_port in SPECIAL_PORTS) else (0.0 if dest_port is not None else math.nan),
        "http_status": http_status,
        "flow_bytes_toserver": flow_bts,
        "flow_bytes_toclient": flow_btc,
        "flow_pkts_toserver": flow_pts,
        "flow_pkts_toclient": flow_ptc,
        "aminer_affected_paths_cnt": math.nan,
        "has_src_ip": has_src_ip,
        "has_command_or_url": has_cmd_url,
    }
    return ts_epoch, host_key, rec


def _parse_aminer(j: Dict[str, Any]) -> Tuple[float, str, Dict[str, Any]]:
    ac = j.get("AnalysisComponent") if isinstance(j.get("AnalysisComponent"), dict) else {}
    ld = j.get("LogData") if isinstance(j.get("LogData"), dict) else {}
    am = j.get("AMiner") if isinstance(j.get("AMiner"), dict) else {}

    ts_list = ld.get("DetectionTimestamp")
    ts_epoch = float(ts_list[-1]) if isinstance(ts_list, list) and ts_list else 0.0
    host_key = str(am.get("ID") or "unknown_host")

    log_res = ld.get("LogResources")
    loc = str(log_res[0]) if isinstance(log_res, list) and log_res else ""
    raw_logs = ld.get("RawLogData")
    raw_log = str(raw_logs[0]) if isinstance(raw_logs, list) and raw_logs else ""
    paths = ac.get("AffectedLogAtomPaths")

    comp_type = str(ac.get("AnalysisComponentType") or "unknown")
    comp_name = str(ac.get("AnalysisComponentName") or "unknown")

    rec = {
        "source_tool": "aminer",
        "rule_id": f"aminer:{comp_type}",
        "decoder_name": comp_name,
        "program_name": "aminer",
        "primary_group": "anomaly",
        "location_type": _normalize_location(loc),
        "proto": "none",
        "app_proto": "none",
        "wazuh_rule_level": math.nan,
        "rule_firedtimes": math.nan,
        "suricata_severity_inv": math.nan,
        "has_full_log": 1.0 if raw_log else 0.0,
        "full_log_len": float(len(raw_log)),
        "rule_groups_count": 0.0,
        "src_port_bucket": math.nan,
        "dest_port_bucket": math.nan,
        "dest_port_special": math.nan,
        "http_status": math.nan,
        "flow_bytes_toserver": math.nan,
        "flow_bytes_toclient": math.nan,
        "flow_pkts_toserver": math.nan,
        "flow_pkts_toclient": math.nan,
        "aminer_affected_paths_cnt": float(len(paths)) if isinstance(paths, list) else 0.0,
        "has_src_ip": 0.0,
        "has_command_or_url": 0.0,
    }
    return ts_epoch, host_key, rec


def _process_scenario(
    scenario: str,
    raw_dir: pathlib.Path,
    sc_intervals: List[Tuple[str, float, float]],
) -> pd.DataFrame:
    events: List[Tuple[float, int, str, Dict[str, Any]]] = []
    seq = 0

    with open(raw_dir / f"{scenario}_wazuh.json", encoding="utf-8") as wf:
        for line in wf:
            line = line.strip()
            if not line or "The average number" in line or not line.startswith("{"):
                continue
            ts_epoch, host_key, rec = _parse_wazuh_or_suricata(json.loads(line))
            events.append((ts_epoch, seq, host_key, rec))
            seq += 1

    with open(raw_dir / f"{scenario}_aminer.json", encoding="utf-8") as af:
        for line in af:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            ts_epoch, host_key, rec = _parse_aminer(json.loads(line))
            events.append((ts_epoch, seq, host_key, rec))
            seq += 1

    # Chronological order for causal sliding windows (no future leakage)
    events.sort(key=lambda item: (item[0], item[1]))

    host_last_ts: Dict[str, float] = {}
    q_1m: Dict[str, deque] = defaultdict(deque)
    q_5m: Dict[str, deque] = defaultdict(deque)
    q_15m: Dict[str, deque] = defaultdict(deque)
    rules_5m: Dict[str, Counter] = defaultdict(Counter)
    sources_5m: Dict[str, Counter] = defaultdict(Counter)

    rows: List[Dict[str, Any]] = []
    for ts_epoch, _, host_key, rec in events:
        prev_ts = host_last_ts.get(host_key)
        delta_t = min(3600.0, max(0.0, ts_epoch - prev_ts)) if prev_ts is not None else 3600.0
        host_last_ts[host_key] = ts_epoch

        dq1 = q_1m[host_key]
        dq5 = q_5m[host_key]
        dq15 = q_15m[host_key]
        rc5 = rules_5m[host_key]
        sc5 = sources_5m[host_key]

        c_1m = ts_epoch - 60.0
        c_5m = ts_epoch - 300.0
        c_15m = ts_epoch - 900.0

        while dq1 and dq1[0] < c_1m:
            dq1.popleft()
        while dq5 and dq5[0][0] < c_5m:
            _, old_rule, old_src = dq5.popleft()
            rc5[old_rule] -= 1
            if rc5[old_rule] <= 0:
                del rc5[old_rule]
            sc5[old_src] -= 1
            if sc5[old_src] <= 0:
                del sc5[old_src]
        while dq15 and dq15[0] < c_15m:
            dq15.popleft()

        rule_id = rec["rule_id"]
        src_tool = rec["source_tool"]

        # Strictly backward-looking counts (before appending current event, +1 or prior count)
        rec["delta_t_host_sec"] = delta_t
        rec["host_cnt_1m"] = float(len(dq1))
        rec["host_cnt_5m"] = float(len(dq5))
        rec["host_cnt_15m"] = float(len(dq15))
        rec["host_unique_rules_5m"] = float(len(rc5))
        rec["host_unique_sources_5m"] = float(len(sc5))
        rec["rule_cnt_host_5m"] = float(rc5.get(rule_id, 0))

        dq1.append(ts_epoch)
        dq5.append((ts_epoch, rule_id, src_tool))
        dq15.append(ts_epoch)
        rc5[rule_id] += 1
        sc5[src_tool] += 1

        phase = _get_phase(sc_intervals, ts_epoch)
        rec["scenario_id"] = scenario
        rec["ts_epoch"] = ts_epoch
        rec["attack_phase"] = phase
        rec["derived_label"] = 0 if phase == "benign" else 1
        rows.append(rec)

    df = pd.DataFrame(rows)
    for col in CATEGORICAL_COLS:
        df[col] = df[col].astype("string")
    for col in NUMERIC_COLS:
        df[col] = df[col].astype(np.float32)
    df["scenario_id"] = df["scenario_id"].astype("string")
    df["attack_phase"] = df["attack_phase"].astype("string")
    df["derived_label"] = df["derived_label"].astype(np.int8)
    return df


def run_preprocessing(data_dir: pathlib.Path) -> pathlib.Path:
    t0 = time.perf_counter()
    raw_dir = data_dir / "raw"
    labels_csv = data_dir / "labels.csv"
    out_dir = data_dir / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "ait_ads_features_v1.parquet"

    intervals = _load_intervals(labels_csv)
    frames: List[pd.DataFrame] = []
    for sc in SCENARIOS:
        s_t0 = time.perf_counter()
        df_sc = _process_scenario(sc, raw_dir, intervals[sc])
        dt = time.perf_counter() - s_t0
        print(f"[M1] {sc:16s}: {len(df_sc):7d} rows in {dt:5.2f}s ({len(df_sc)/dt:,.0f} ev/s)")
        frames.append(df_sc)

    full_df = pd.concat(frames, ignore_index=True)
    full_df.to_parquet(out_path, index=False, compression="snappy")
    total_dt = time.perf_counter() - t0
    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[M1] Saved {len(full_df):,} rows -> {out_path} ({size_mb:.2f} MB) in {total_dt:.2f}s ({len(full_df)/total_dt:,.0f} ev/s)")
    return out_path


if __name__ == "__main__":
    default_data = pathlib.Path(__file__).resolve().parents[2] / "data" / "ait_ads"
    run_preprocessing(default_data)
