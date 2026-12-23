"""The demo must show real behavior: no answers in the data, no lost evidence, no lost analysis."""
from __future__ import annotations

import datetime as dt
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests", ROOT / "ml"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.agent_investigator import _clip, _is_related, _verify_candidates
from app.agent_tools import MAX_TOOL_CHARS, AgentToolExecutor
from app.case_opener import run_grouping_to_cases
from app.config import Settings
from app.demo_scenarios import build_demo_records
from app.models import Incident
from app.seeder import seed_demo_scenarios
from app.wazuh_adapter import WazuhAdapter
from eval_demo import DemoIndexer

NOW = dt.datetime(2026, 12, 20, 12, 0, tzinfo=dt.timezone.utc)
TRUTH = json.loads((ROOT / "ml" / "demo_ground_truth.json").read_text(encoding="utf-8"))["cases"]


def _seeded() -> tuple[DemoIndexer, Settings, list[Incident]]:
    idx, cfg = DemoIndexer(), Settings()
    seed_demo_scenarios(idx, NOW)  # type: ignore[arg-type]
    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline")  # type: ignore[arg-type]
    return idx, cfg, [Incident.model_validate(i) for i in res["incidents"]]


def _by_ip(incidents: list[Incident], ip: str) -> Incident:
    return next(i for i in incidents if i.sourceIp == ip)


def test_raw_telemetry_never_names_the_answer() -> None:
    words = re.compile(r"scheduled|backup job|web ?shell|brute|malicious|benign|false.?positive|attacker", re.I)
    for r in build_demo_records(NOW):
        if r.key.startswith("i-"):  # the prompt injection case is allowed to lie
            continue
        assert not words.search(r.event["event"]["original"] + (r.rule or {}).get("title", "")), r.key


def test_app_code_never_reads_the_ground_truth() -> None:
    for f in (ROOT / "app").glob("*.py"):
        if f.name != "demo_scenarios.py":  # only its docstring points to the file
            assert "ground_truth" not in f.read_text(encoding="utf-8"), f.name


def test_seeding_creates_no_verdict() -> None:
    _, _, incidents = _seeded()
    assert {(i.host, i.sourceIp) for i in incidents} == {(c["host"], c["sourceIp"]) for c in TRUTH}
    assert all(i.verdict == "needs_analyst" and i.investigationMode == "none" for i in incidents)


def test_tool_output_keeps_the_rare_records_and_stays_valid_json() -> None:
    idx, cfg, incidents = _seeded()
    wa = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    for ip, needle in (("198.51.100.77", "sudo: deploy"), ("203.0.113.58", "php-fpm"), ("203.0.113.91", "php-fpm")):
        inc = _by_ip(incidents, ip)
        out = AgentToolExecutor(wa, inc).execute("query_host_timeline", {"host": inc.host})
        data = json.loads(out)
        assert len(out) <= MAX_TOOL_CHARS and needle in out
        assert all(r["sourceIp"] in ("", ip) for r in data["timeline"])


def test_verdict_agent_gets_a_sample_of_every_related_behavior() -> None:
    idx, cfg, incidents = _seeded()
    wa = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    inc = _by_ip(incidents, "203.0.113.58")
    ex = AgentToolExecutor(wa, inc)
    ex.execute("query_host_timeline", {"host": inc.host})
    ex.execute("query_ip_events", {"source_ip": inc.sourceIp})
    evidence, _ = _verify_candidates(wa, inc, [], ex)  # the LLM cited nothing
    text = " ".join(e.summary for e in evidence)
    assert "404" in text and "POST" in text and "php-fpm" in text
    assert next(e for e in evidence if "php-fpm" in e.summary).link == "host_only"
    assert [e.timestamp for e in evidence] == sorted(e.timestamp for e in evidence)


def test_other_attackers_on_the_same_host_are_not_related() -> None:
    _, _, incidents = _seeded()
    inc = _by_ip(incidents, "192.0.2.144")
    other = {"_id": "x", "_source": {"source": {"ip": "203.0.113.58"}, "wazuh": {"agent": {"name": "app-01"}}}}
    assert not _is_related(other, inc)


def test_new_behavior_of_a_trusted_source_is_reported() -> None:
    idx, cfg, incidents = _seeded()
    wa = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    for ip, expect_new in (("10.0.1.30", True), ("10.0.1.25", False)):
        inc = _by_ip(incidents, ip)
        res = json.loads(AgentToolExecutor(wa, inc).execute("count_similar_past_events", {"source_ip": ip, "host": inc.host}))
        assert res["activeDays"] >= 13 and bool(res["newBehaviors"]) is expect_new


def test_regrouping_keeps_the_investigation() -> None:
    idx, cfg, incidents = _seeded()
    inc = _by_ip(incidents, "203.0.113.58")
    inc.summary, inc.investigationMode, inc.nextSteps = "LLM analizi", "llm", ["adım"]
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())
    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline")  # type: ignore[arg-type]
    after = next(i for i in res["incidents"] if i["id"] == inc.id)
    assert (after["summary"], after["investigationMode"], after["nextSteps"]) == ("LLM analizi", "llm", ["adım"])
    assert after["alertsSinceInvestigation"] == 0


def test_clip_never_cuts_a_word() -> None:
    assert _clip("Birinci cümle burada bitti. İkinci cümle uzun", 35) == "Birinci cümle burada bitti."
    assert _clip("tekkelimeler arasinda kesilir", 20) == "tekkelimeler…"
