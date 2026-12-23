"""
Runs the demo scenarios end to end (grouping + 3 agents + real LLM) and compares every verdict
with `demo_ground_truth.json`. Uses an in-memory Indexer, so live Wazuh data is not touched.

    python ml/eval_demo.py --repeat 3 --out models/demo_eval.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "ml"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.agent_investigator import investigate_incident_agentic  # noqa: E402
from app.case_opener import run_grouping_to_cases  # noqa: E402
from app.config import Settings  # noqa: E402
from app.models import Incident  # noqa: E402
from app.seeder import seed_demo_scenarios  # noqa: E402
from eval_agentic_benchmark import BenchmarkIndexer, predict_severity_rule  # noqa: E402

SHORT = {"likely_true_positive": "TP", "likely_false_positive": "FP", "needs_analyst": "NA"}


class DemoIndexer(BenchmarkIndexer):
    def create_stream_doc(
        self, stream_name: str, doc_id: str, body: dict[str, Any], refresh: bool = False
    ) -> tuple[bool, dict[str, Any]]:
        return True, self.index_doc(f".ds-{stream_name}-000001", doc_id, body)

    def search_newest(self, index_pattern: str, query: dict[str, Any], limit: int) -> list[dict[str, Any]]:
        return self.search(index_pattern, query, size=limit, sort=[{"@timestamp": "desc"}])[::-1]

    def refresh(self, target: str) -> None:
        pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--model-dir", default=str(ROOT / "models"))
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    cfg = Settings()
    cfg.alertbert_model_dir = args.model_dir
    if not cfg.llm_base_url:
        raise SystemExit("LLM_BASE_URL is not set")
    truth = json.loads((ROOT / "ml" / "demo_ground_truth.json").read_text(encoding="utf-8"))["cases"]
    by_entity = {(c["host"], c["sourceIp"]): c for c in truth}

    jobs: list[tuple[int, DemoIndexer, Incident]] = []
    for rep in range(args.repeat):
        idx = DemoIndexer()
        seed_demo_scenarios(idx, dt.datetime.now(dt.timezone.utc))  # type: ignore[arg-type]
        grouped = run_grouping_to_cases(idx, cfg)  # type: ignore[arg-type]
        if rep == 0:
            print(f"{grouped['rawFindings']} alerts -> {grouped['incidentCount']} incidents")
        jobs += [(rep, idx, Incident.model_validate(i)) for i in grouped["incidents"]]

    def run(job: tuple[int, DemoIndexer, Incident]) -> dict[str, Any]:
        rep, idx, inc = job
        case = by_entity[(inc.host, inc.sourceIp)]
        t0 = time.perf_counter()
        res = investigate_incident_agentic(inc.id, idx, cfg)  # type: ignore[arg-type]
        out = res["incident"]
        return {
            "case": case["id"], "what": case["what"], "run": rep + 1, "alerts": inc.rawAlertCount,
            "ruleSeverity": inc.severity, "expected": case["expected"],
            "severityRule": predict_severity_rule(inc), "agentic": out["verdict"],
            "confidence": out["confidence"], "mode": res["mode"], "reason": res.get("reason"),
            "seconds": round(time.perf_counter() - t0, 1), "verified": res["verifiedEvidenceCount"],
            "rejected": len(res["rejectedHallucinatedDocIds"]), "title": out["title"], "summary": out["summary"],
            "newBehaviors": (out.get("baseline") or {}).get("newBehaviors"),
        }

    with ThreadPoolExecutor(args.workers) as pool:
        rows = sorted(pool.map(run, jobs), key=lambda r: (r["case"], r["run"]))

    for r in rows:
        ok = "ok " if r["agentic"] == r["expected"] else "BAD"
        print(
            f"{ok} {r['case']}#{r['run']} n={r['alerts']:2d} sev={r['ruleSeverity']:8s} expected={SHORT[r['expected']]} "
            f"severityRule={SHORT[r['severityRule']]} agentic={SHORT[r['agentic']]}({r['confidence']:.2f}) "
            f"{r['mode']} {r['seconds']}s ev={r['verified']} rej={r['rejected']} | {r['title']}"
        )
    total = len(rows)
    summary = {
        "model": cfg.llm_model, "runs": args.repeat, "evaluated": total,
        "agenticCorrect": sum(r["agentic"] == r["expected"] for r in rows),
        "severityRuleCorrect": sum(r["severityRule"] == r["expected"] for r in rows),
        "attacksMissedAsFp": sum(
            r["expected"] == "likely_true_positive" and r["agentic"] == "likely_false_positive" for r in rows
        ),
        "meanSeconds": round(sum(r["seconds"] for r in rows) / total, 1),
        "maxSeconds": max(r["seconds"] for r in rows),
    }
    print(json.dumps(summary, ensure_ascii=False))
    if args.out:
        Path(args.out).write_text(
            json.dumps({"summary": summary, "rows": rows}, ensure_ascii=False, indent=2), encoding="utf-8"
        )


if __name__ == "__main__":
    main()
