"""Run the investigation agent on real AIT-ADS incidents instead of the synthetic scenario.

python -m investigation.real_run --data <ait_ads folder> --scenario russellmitchell

AIT-LDSv2 (the raw logs) is not downloaded yet, so the agent searches the logs that are inside the alerts:
every Wazuh alert keeps its original log line (full_log) and every Suricata alert its flow. That is less than
the full logs (lines that raised no alert are missing), but it is real data from the scenario.

A real incident can hold thousands of alerts, so the model sees a summary (count per signature) and a few
representative alerts: the first and last of each signature.
"""

import argparse
import json
import re
import time
from collections import Counter
from datetime import timedelta
from pathlib import Path

from . import agent, ait_ads, grouping, tools

AUTH_DECODERS = {"pam", "sshd", "sudo", "su", "dovecot", None}
WEB_LINE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_REPRESENTATIVES = 24


def _ts(a) -> str:
    return a.timestamp.strftime(FMT)


def log_tables(alerts: list) -> dict:
    """The four tables the tools search, filled from the alerts' own log lines and flows."""
    auth, web, flow, dns = [], [], [], []
    for a in alerts:
        r, data = a.raw_event, a.raw_event.get("data", {})
        line = r.get("full_log") or ""
        if a.source == "suricata":
            f = data.get("flow", {})
            flow.append({"ts": _ts(a), "src_ip": a.src_ip, "dest_ip": a.dest_ip, "dest_port": a.dest_port,
                         "proto": a.protocol, "bytes": int(f.get("bytes_toserver", 0)) + int(f.get("bytes_toclient", 0)),
                         "signature": data.get("alert", {}).get("signature", "")})
            if "dns" in data:
                dns.append({"ts": _ts(a), "host": a.host, "src_ip": a.src_ip,
                            "query": str(data["dns"].get("rrname", data["dns"]))[:120]})
        elif a.event_type == "web-accesslog" and (m := WEB_LINE.match(line)):
            web.append({"ts": _ts(a), "host": a.host, "src_ip": m[1], "method": m[2], "path": m[3][:160],
                        "status": int(m[4]), "user_agent": m[5][:80]})
        elif a.event_type in AUTH_DECODERS and line:
            auth.append({"ts": _ts(a), "host": a.host, "line": line[:220]})
    empty = {"auth": {"ts": "", "host": "", "line": ""},
             "web": {"ts": "", "host": "", "src_ip": "", "method": "", "path": "", "status": 0, "user_agent": ""},
             "flow": {"ts": "", "src_ip": "", "dest_ip": "", "dest_port": 0, "proto": "", "bytes": 0, "signature": ""},
             "dns": {"ts": "", "host": "", "src_ip": "", "query": ""}}
    tables = {"auth": auth, "web": web, "flow": flow, "dns": dns}
    return {k: v or [empty[k]] for k, v in tables.items()}


def as_incident(n: int, alerts: list, group: list, labels: list, reasons: Counter) -> tuple:
    members = [alerts[i] for i in group]
    by_sig = Counter(grouping.signature(a) for a in members)
    reps = []
    for sig, _ in by_sig.most_common(MAX_REPRESENTATIVES // 2):
        same = [i for i in group if grouping.signature(alerts[i]) == sig]
        reps += [same[0]] + ([same[-1]] if len(same) > 1 else [])
    reps = sorted(set(reps), key=lambda i: alerts[i].timestamp)
    rows = {}
    for i in reps:
        a = alerts[i]
        rows[f"AL-{i}"] = {"alert_id": f"AL-{i}", "ts": _ts(a), "host": a.host, "source": a.source,
                           "rule_id": a.rule_id, "level": a.severity, "description": a.rule_description,
                           "src_ip": a.src_ip, "dest_ip": a.dest_ip,
                           "log": (a.raw_event.get("full_log") or a.raw_event.get("data", {}).get("http", {}).get("url") or "")[:160],
                           "truth": labels[i]}
    summary = "; ".join(f"{c} x {d[:60]}" for (_, d), c in by_sig.most_common(8))
    incident = {
        "incident_id": f"RM-{n:02d}",
        "alert_ids": list(rows),
        "hosts": sorted({a.host for a in members if a.host}),
        "ips": sorted({ip for a in members for ip in (a.src_ip, a.dest_ip) if ip}),
        "start": _ts(members[0]), "end": _ts(members[-1]),
        "max_level": max(a.severity for a in members),
        "correlation_reasons": [f"{len(members)} alerts in total, linked by: "
                                + ", ".join(f"{k} ({v})" for k, v in reasons.items()),
                                f"alerts per signature: {summary}",
                                f"the {len(rows)} alerts listed are the first and last of each signature"],
        "truth": sorted({labels[i] for i in group}),
    }
    return incident, rows


def pick(alerts: list, groups: list, labels: list) -> list:
    """Three groups worth comparing: the largest attack group and the two largest background groups."""
    attack = [g for g in groups if any(labels[i] != "-" for i in g)]
    background = [g for g in groups if all(labels[i] == "-" for i in g)]
    return sorted(attack, key=len, reverse=True)[:1] + sorted(background, key=len, reverse=True)[:2]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data")
    ap.add_argument("--scenario", default="russellmitchell")
    ap.add_argument("--only", type=int, nargs="*", help="incident numbers to run (default: all three)")
    ap.add_argument("--margin-min", type=int, default=60, help="minutes searched before and after an incident")
    args = ap.parse_args()
    data = ait_ads.find_data(args.data)
    alerts, _ = ait_ads.load(data / f"{args.scenario}_wazuh.json")
    labels = [ait_ads.phase_of(a, ait_ads.phases(data / "labels.csv", args.scenario)) for a in alerts]
    muted = grouping.routine_signatures(alerts)
    groups, _ = grouping.rules(alerts, 900, muted=muted)
    opened = grouping.to_investigate(alerts, groups, muted=muted)

    tools.MARGIN = timedelta(minutes=args.margin_min)
    db = tools.open_store(log_tables(alerts))
    out = Path(__file__).parent / "outputs" / "real"
    out.mkdir(exist_ok=True)
    for n, group in enumerate(pick(alerts, opened, labels), 1):
        if args.only and n not in args.only:
            continue
        _, reasons = grouping.rules([alerts[i] for i in group], 900)
        incident, rows = as_incident(n, alerts, group, labels, reasons)
        for mode in (False, True):
            t0 = time.time()
            result = agent.investigate(incident, rows, db, mode)
            result["incident"] = incident
            result["alerts"] = rows
            name = f"{incident['incident_id']}_{'investigation' if mode else 'alerts_only'}.json"
            (out / name).write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            r = result.get("report") or {}
            print(f"{name}: {r.get('verdict')} / {r.get('confidence')}, {len(result['steps'])} searches, "
                  f"{result['verification']}, {time.time() - t0:.0f} s, truth {incident['truth']}")


if __name__ == "__main__":
    main()
