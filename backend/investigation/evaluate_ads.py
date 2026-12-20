"""Measure alert grouping on one AIT-ADS scenario.

python -m investigation.evaluate_ads --data <ait_ads folder> --scenario russellmitchell

Truth comes from labels.csv: an alert inside an attack phase's time window is an attack alert, all others are
background and belong to no incident. Two views:
- campaign: all phases of the scenario are one incident (one attacker, one story)
- phase: each phase is its own incident
Time windows also catch routine alerts that happen during an attack, so these numbers are a rough guide.
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from . import ait_ads, grouping

METHODS = [
    ("time only, 60 s", lambda a: grouping.time_delta(a, 60)),
    ("time only, 300 s", lambda a: grouping.time_delta(a, 300)),
    ("rules, 300 s window", lambda a: grouping.rules(a, 300)),
    ("rules, 900 s window", lambda a: grouping.rules(a, 900)),
    ("rules, 900 s, level >= 6", lambda a: grouping.rules(a, 900, min_level=6)),
    ("rules, 900 s, routine muted", "muted"),
]


def evaluate(alerts: list, labels: list) -> dict:
    campaign = [None if p == "-" else "attack" for p in labels]
    phase = [None if p == "-" else p for p in labels]
    rows = []
    routine = grouping.routine_signatures(alerts)
    for name, method in METHODS:
        muted = routine if method == "muted" else frozenset()
        groups, reasons = grouping.rules(alerts, 900, muted=muted) if muted else method(alerts)
        open_ = grouping.to_investigate(alerts, groups, muted=muted)
        attack_groups = [g for g in groups if any(labels[i] != "-" for i in g)]
        background_in_attack_groups = sum(labels[i] == "-" for g in attack_groups for i in g)
        rows.append({
            "method": name,
            "muted_signatures": sorted(" / ".join(sig) for sig in muted),
            "groups": len(groups),
            "groups_to_investigate": len(open_),
            "groups_with_attack_alerts": len(attack_groups),
            "background_alerts_merged_into_them": background_in_attack_groups,
            "campaign": grouping.scores(campaign, groups),
            "phase": grouping.scores(phase, groups),
            "links": dict(reasons),
        })
    return rows


def phase_breakdown(alerts: list, labels: list, groups: list) -> list:
    where = {}
    for g_id, g in enumerate(groups):
        for i in g:
            where[i] = g_id
    out = []
    for p in sorted({x for x in labels if x != "-"}, key=labels.index):
        members = [i for i, x in enumerate(labels) if x == p]
        hit = Counter(where[i] for i in members)
        main, n_main = hit.most_common(1)[0]
        out.append({"phase": p, "alerts": len(members), "groups": len(hit),
                    "share_in_largest_group": round(n_main / len(members), 3),
                    "largest_group_size": len(groups[main]),
                    "background_in_largest_group": sum(labels[i] == "-" for i in groups[main]),
                    "top_rules": Counter(alerts[i].rule_description[:50] for i in members).most_common(3)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data")
    ap.add_argument("--scenario", default="russellmitchell")
    args = ap.parse_args()
    data = ait_ads.find_data(args.data)
    alerts, counts = ait_ads.load(data / f"{args.scenario}_wazuh.json")
    spans = ait_ads.phases(data / "labels.csv", args.scenario)
    labels = [ait_ads.phase_of(a, spans) for a in alerts]
    rows = evaluate(alerts, labels)
    best_groups, _ = grouping.rules(alerts, 900)
    result = {"scenario": args.scenario, "loading": counts,
              "alerts_per_phase": dict(Counter(labels)), "methods": rows,
              "phases_with_rules_900s": phase_breakdown(alerts, labels, best_groups)}
    out = Path(__file__).parent / "outputs" / f"ait_ads_{args.scenario}_grouping.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print(f"{counts['read']} read, {counts['kept']} kept after removing copies and duplicates")
    print(f"{'method':26} {'groups':>6} {'to open':>7} {'bg merged':>9}  campaign P/R/F1        phase P/R/F1")
    for r in rows:
        c, p = r["campaign"], r["phase"]
        print(f"{r['method']:26} {r['groups']:>6} {r['groups_to_investigate']:>7} "
              f"{r['background_alerts_merged_into_them']:>9}  {c['precision']:.3f}/{c['recall']:.3f}/{c['f1']:.3f}"
              f"     {p['precision']:.3f}/{p['recall']:.3f}/{p['f1']:.3f}")
    print("\nphases, rules 900 s:")
    for ph in result["phases_with_rules_900s"]:
        print(f"  {ph['phase']:22} {ph['alerts']:>5} alerts in {ph['groups']:>4} groups, "
              f"{ph['share_in_largest_group']:.0%} in the largest ({ph['largest_group_size']} alerts, "
              f"{ph['background_in_largest_group']} background)")
    print(f"\nwritten to {out.name}")


if __name__ == "__main__":
    main()
