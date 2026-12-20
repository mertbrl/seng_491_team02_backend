"""Tests for the investigation prototype. A fake LLM is used, so Ollama is not needed."""

import json

from investigation import tools
from investigation.agent import check, investigate
from investigation.correlate import incidents, pairwise_scores, rule_based, time_delta
from investigation.scenario import ATTACKER, HOSTS, build

SCENARIO = build()
ALERTS = {a["alert_id"]: a for a in SCENARIO["alerts"]}


def _incidents():
    groups, edges = rule_based(SCENARIO["alerts"], host_ips=HOSTS)
    return incidents(SCENARIO["alerts"], groups, edges)


def test_rule_based_separates_the_three_incidents_and_drops_noise():
    assert [i["truth"] for i in _incidents()] == [["B1"], ["A1"], ["B2"]]


def test_time_only_grouping_with_a_long_window_merges_unrelated_alerts():
    groups, _ = time_delta(SCENARIO["alerts"], 900)
    assert pairwise_scores(SCENARIO["alerts"], groups)["precision"] < 0.5


def test_tools_record_errors_empty_results_and_keep_to_the_incident_window():
    mail = _incidents()[0]
    db, ledger = tools.open_store(SCENARIO["logs"]), tools.Ledger()
    tools.run(db, mail, "auth_events", {"host": "web-01"}, ledger)            # host outside the incident
    tools.run(db, mail, "web_requests_by_ip", {"ip": "not-an-ip"}, ledger)
    tools.run(db, mail, "web_requests_by_ip", {"ip": ATTACKER}, ledger)       # the attack is after this window
    assert [s["result"] for s in ledger.steps] == ["error", "error", "empty"]


def test_same_log_line_keeps_one_id():
    mail = _incidents()[0]
    db, ledger = tools.open_store(SCENARIO["logs"]), tools.Ledger()
    first = tools.run(db, mail, "search_text", {"host": "mail-01", "word": "auth failed"}, ledger)
    tools.run(db, mail, "search_text", {"host": "mail-01", "word": "auth failed", "ip": "ignored"}, ledger)
    assert len(ledger.evidence) == len(first) and ledger.steps[0]["refs"] == ledger.steps[1]["refs"]


def _report(**changes):
    report = {"summary": "x", "timeline": [], "evidence_for_attack": [{"ref": "AL-001", "statement": "x"}],
              "evidence_for_normal_activity": [], "gaps": [], "verdict": "malicious", "confidence": "low",
              "attack_type": "x", "recommended_steps": []}
    return {**report, **changes}


def test_check_catches_wrong_time_invented_ip_and_inconsistent_verdict():
    mail = _incidents()[0]
    first = mail["alert_ids"][0]
    report = _report(
        timeline=[{"time": "23:59", "ref": first, "event": "x"}],
        evidence_for_attack=[{"ref": first, "statement": "seen from 10.66.66.66"}],
        evidence_for_normal_activity=[{"ref": first, "statement": "a"}, {"ref": first, "statement": "b"}],
    )
    errors = " ".join(check(report, mail, ALERTS, tools.Ledger()))
    for expected in ("not 23:59", "10.66.66.66", "does not follow your own evidence"):
        assert expected in errors


def test_investigation_runs_searches_skips_repeats_and_retries_a_bad_report():
    mail = _incidents()[0]
    first = mail["alert_ids"][0]
    search = {"tool": "auth_lines_with_ip", "host": "mail-01", "ip": "172.16.0.7", "word": "", "why": "x"}
    answers = iter([
        json.dumps({"queries": [search]}),
        json.dumps({"queries": [search]}),          # same search again: the loop stops
        json.dumps(_report(verdict="benign")),      # no evidence for normal activity: rejected
        json.dumps(_report(verdict="benign", evidence_for_attack=[],
                           evidence_for_normal_activity=[{"ref": "LOG-7", "statement": "lena logged in"}])),
    ])
    seen = []

    def fake(system, user, schema):
        seen.append(user)
        return next(answers)

    result = investigate(mail, ALERTS, tools.open_store(SCENARIO["logs"]), True, fake)
    assert len(result["steps"]) == 1 and result["steps"][0]["result"] == "found"
    assert (result["verification"], result["attempts"]) == ("verified", 2)
    assert "needs at least one item in evidence_for_normal_activity" in seen[-1]
    assert first in seen[0]


def test_networkx_rule_graph_matches_rule_based_and_entity_graph_over_merges():
    from investigation.graph import compare
    rows = {r["method"]: r for r in compare(SCENARIO["alerts"], HOSTS)}
    assert rows["rules in a NetworkX graph"]["false_merges"] == 0
    assert rows["entity graph (IP + host links)"]["false_merges"] > 0


def test_prototype_data_and_saved_outputs_fit_the_shared_contracts():
    from pathlib import Path
    from investigation.contracts import Investigation, alert_from_prototype, incident_from_prototype
    for a in SCENARIO["alerts"]:
        alert_from_prototype(a)
    for i in _incidents():
        incident_from_prototype(i)
    outputs = sorted((Path(__file__).parents[1] / "investigation" / "outputs").glob("INC-*.json"))
    assert outputs
    for f in outputs:
        Investigation.model_validate(json.loads(f.read_text(encoding="utf-8")))
