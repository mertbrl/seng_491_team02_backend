"""Bundle the real AIT-ADS results into one JSON file for the frontend mock.

python -m investigation.export_mock <frontend>/src/mock/data/real_investigations.json
"""

import json
import sys
from pathlib import Path

OUT = Path(__file__).parent / "outputs"


def build(scenario: str = "russellmitchell") -> dict:
    grouping = json.loads((OUT / f"ait_ads_{scenario}_grouping.json").read_text(encoding="utf-8"))
    incidents = []
    for f in sorted((OUT / "real").glob("*_investigation.json")):
        inv = json.loads(f.read_text(encoding="utf-8"))
        only = json.loads(f.with_name(f.name.replace("_investigation", "_alerts_only")).read_text(encoding="utf-8"))
        inc = inv["incident"]
        phases = [p for p in inc["truth"] if p != "-"]
        keep = ("report", "verification", "problems", "attempts", "steps", "evidence", "model", "latency_s")
        incidents.append({
            **{k: inc[k] for k in ("incident_id", "alert_ids", "hosts", "ips", "start", "end", "max_level",
                                   "correlation_reasons")},
            "total_alerts": int(inc["correlation_reasons"][0].split()[0]),
            "alerts": list(inv["alerts"].values()),
            "truth_text": f"inside attack phases: {', '.join(phases)}" if phases else "outside every attack phase",
            "runs": {"investigation": {k: inv[k] for k in keep}, "alerts_only": {k: only[k] for k in keep}},
        })
    return {
        "note": f"AIT-ADS, scenario {scenario}. Alerts and labels are real; the agent searched the log lines kept "
                "inside the alerts (AIT-LDSv2 not used yet).",
        "loading": grouping["loading"],
        "methods": [{k: m[k] for k in ("method", "groups", "groups_to_investigate", "groups_with_attack_alerts",
                                       "background_alerts_merged_into_them", "campaign")} for m in grouping["methods"]],
        "phases": grouping["phases_with_rules_900s"],
        "incidents": incidents,
    }


if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"written {target} ({target.stat().st_size // 1024} KB)")
