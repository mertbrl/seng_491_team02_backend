"""Work that happens without a button, and the limits that keep it from spending too much."""
from __future__ import annotations

import datetime as dt
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests", ROOT / "ml"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import app.agent_investigator as investigator
import app.main as main
from app.automation import AlreadyRunning, Automation
from app.case_opener import run_grouping_to_cases
from app.chat_service import incident_facts
from app.config import Settings
from app.insights import past_decisions, related_incidents
from app.llm_client import LLMResponse, ToolCall
from app.models import FeedbackRequest, Incident
from app.seeder import seed_demo_scenarios, seed_followup_alerts
from app.wazuh_adapter import WazuhAdapter
from eval_demo import DemoIndexer

MAILBOX, BACKUP = "10.0.3.40", "10.0.1.25"


class Indexer(DemoIndexer):
    def count(self, index_pattern: str, query: dict[str, Any] | None = None) -> int:
        return len(self.search(index_pattern, query or {"match_all": {}}, size=10**6))


class FakeLLM:
    """Plan, one tool call, findings, verdict. Never leaves the process."""

    def __init__(self, on_verdict: Callable[[], None] | None = None, fail: bool = False) -> None:
        self.on_verdict, self.fail, self.payloads = on_verdict, fail, []

    def chat(self, messages: list[dict[str, Any]], tools: Any = None, **_: Any) -> LLMResponse:
        if self.fail:
            raise RuntimeError("LLM HTTP 402")
        if tools:
            if messages[-1]["role"] == "tool":
                return LLMResponse('{"findings_summary": "ok", "candidate_evidence": []}')
            return LLMResponse("", [ToolCall("1", "get_incident_alerts", {})])
        if "Verification" not in messages[0]["content"]:
            return LLMResponse('{"hypothesis": "h"}')
        self.payloads.append((messages[0]["content"], json.loads(messages[1]["content"])))
        if self.on_verdict:
            self.on_verdict()
        return LLMResponse('{"verdict": "likely_false_positive", "confidence": 0.8, "title": "T", "summary": "S"}')


@pytest.fixture()
def lab(monkeypatch: pytest.MonkeyPatch) -> tuple[Indexer, Settings, Automation, FakeLLM]:
    idx, cfg, llm = Indexer(), Settings(), FakeLLM()
    cfg.llm_base_url, cfg.grouper_mode, cfg.auto_daily_limit = "http://unused", "baseline", 30
    cfg.auto_investigate = True
    monkeypatch.setattr(investigator, "_build_llm_client", lambda _cfg: llm)
    auto = Automation(idx, cfg, WazuhAdapter(idx, cfg))  # type: ignore[arg-type]
    monkeypatch.setattr(main, "indexer", idx)
    monkeypatch.setattr(main, "settings", cfg)
    monkeypatch.setattr(main, "wazuh_adapter", auto.adapter)
    monkeypatch.setattr(main, "automation", auto)
    seed_demo_scenarios(idx, dt.datetime.now(dt.timezone.utc))  # type: ignore[arg-type]
    return idx, cfg, auto, llm


def _drain(auto: Automation, rounds: int = 40) -> None:
    for _ in range(rounds):
        auto.tick()
        while auto.status()["running"]:
            time.sleep(0.002)


def _incidents(idx: Indexer, cfg: Settings) -> list[Incident]:
    return [Incident.model_validate(h["_source"]) for h in idx.search(cfg.incidents_index, {"match_all": {}}, size=500)]


def _ip(idx: Indexer, cfg: Settings, ip: str) -> Incident:
    return next(i for i in _incidents(idx, cfg) if i.sourceIp == ip)


def test_new_alerts_are_grouped_and_investigated_once(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    _drain(auto)
    assert {i.investigationMode for i in _incidents(idx, cfg)} == {"llm"}
    assert len(llm.payloads) == len(_incidents(idx, cfg)) == auto.status()["autoInvestigations"]


def test_daily_limit_survives_a_restart(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    cfg.auto_daily_limit = 3
    _drain(auto)
    again = Automation(idx, cfg, auto.adapter)
    _drain(again, 5)
    assert len(llm.payloads) == 3 and again.status()["limitReached"]


def test_switched_off_only_groups(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    auto.set_enabled(False)
    _drain(auto, 3)
    assert _incidents(idx, cfg) and not llm.payloads
    assert Automation(idx, cfg, auto.adapter).status()["enabled"] is False


def test_llm_error_pauses_instead_of_retrying(lab: Any) -> None:
    _, _, auto, llm = lab
    llm.fail = True
    _drain(auto, 10)
    status = auto.status()
    assert status["autoInvestigations"] <= 2 and "402" in status["lastError"]


def test_same_incident_never_runs_twice_at_once(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)

    def second() -> None:
        with pytest.raises(AlreadyRunning):
            auto.investigate(inc.id)

    llm.on_verdict = second
    assert auto.investigate(inc.id)["mode"] == "llm_agentic"


def test_decision_made_during_the_investigation_is_kept(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)
    llm.on_verdict = lambda: main.submit_feedback(inc.id, FeedbackRequest(decision="true_positive", note="n"))
    auto.investigate(inc.id)
    after = _ip(idx, cfg, BACKUP)
    assert (after.analystDecision, after.analystNote, after.investigationMode) == ("true_positive", "n", "llm")


def test_undoing_a_decision_removes_its_note(lab: Any) -> None:
    idx, cfg, auto, _ = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)
    main.submit_feedback(inc.id, FeedbackRequest(decision="false_positive", note="yedek"))
    main.submit_feedback(inc.id, FeedbackRequest(decision="pending"))
    assert _ip(idx, cfg, BACKUP).analystNote is None


def test_earlier_decision_reaches_the_analyst_and_the_agent(lab: Any) -> None:
    idx, cfg, auto, llm = lab
    cfg.grouper_mode, cfg.alertbert_model_dir = "alertbert", str(ROOT / "models")
    auto.set_enabled(False)
    auto.tick()
    first = _ip(idx, cfg, MAILBOX)
    auto.investigate(first.id)
    assert "pastAnalystDecisions" not in llm.payloads[-1][0] + json.dumps(llm.payloads[-1][1])
    main.submit_feedback(first.id, FeedbackRequest(decision="false_positive", note="eski parola"))
    seed_followup_alerts(idx)  # type: ignore[arg-type]
    auto.tick()
    new = next(i for i in _incidents(idx, cfg) if i.sourceIp == MAILBOX and i.id != first.id)
    assert new.rawAlertCount == 6 and new.analystDecision == "pending"
    row = next(i for i in main.list_incidents()["incidents"] if i["id"] == new.id)
    assert row["pastDecisions"]["falsePositive"] == 1 and row["pastDecisions"]["lastNote"] == "eski parola"
    assert row["related"][0]["id"] == first.id and row["related"][0]["strong"]
    auto.investigate(new.id)
    assert llm.payloads[-1][1]["pastAnalystDecisions"]["falsePositive"] == 1


def test_links_need_a_reason(lab: Any) -> None:
    idx, cfg, auto, _ = lab
    auto.set_enabled(False)
    auto.tick()
    all_inc = _incidents(idx, cfg)
    a = _ip(idx, cfg, "198.51.100.77")
    links = related_incidents(a, all_inc)
    assert links and all(link["strong"] is False for link in links)  # only shares the machine
    assert past_decisions(a, all_inc) is None


def test_explanation_costs_one_call(lab: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    idx, cfg, auto, _ = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)
    calls: list[str] = []
    monkeypatch.setattr(main, "explain_incident", lambda _c, i: calls.append(i.id) or "**Ne oldu?** x")
    with pytest.raises(main.HTTPException):
        main.explain(inc.id)  # nothing to explain yet
    auto.investigate(inc.id)
    assert main.explain(inc.id)["cached"] is False and main.explain(inc.id)["cached"] is True
    run_grouping_to_cases(idx, cfg, adapter=auto.adapter)  # type: ignore[arg-type]
    assert main.explain(inc.id)["cached"] is True and len(calls) == 1
    auto.investigate(inc.id)
    assert main.explain(inc.id)["cached"] is False


def test_texts_for_the_analyst_use_the_time_shown_on_screen(lab: Any) -> None:
    idx, cfg, auto, _ = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)
    inc.firstSeen, inc.lastSeen = "2026-12-23T22:30:00.000Z", "2026-12-23T23:00:00.000Z"
    assert "24.12.2026 01:30:00 - 24.12.2026 02:00:00" in incident_facts(inc)


def test_wazuh_case_shows_the_assessment(lab: Any) -> None:
    idx, cfg, auto, _ = lab
    auto.set_enabled(False)
    auto.tick()
    inc = _ip(idx, cfg, BACKUP)
    auto.investigate(inc.id)
    inc = _ip(idx, cfg, BACKUP)
    case = auto.adapter.read_finding_case(inc.anchorFindingIndex, inc.anchorFindingId)
    assert "ai-yanlis-alarm" in case["tags"] and "Muhtemel yanlis alarm" in case["comments"][-1]["comment"]
