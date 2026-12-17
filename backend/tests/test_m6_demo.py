"""Tests for the M6 demo. A fake LLM is used, so Ollama is not needed."""

import json

import pytest

from llm.m6_demo import HERE, build_messages, check, explain


def load(name):
    return json.loads((HERE / "examples" / f"{name}.json").read_text(encoding="utf-8"))


def good_answer():
    return {
        "what_happened": "x",
        "evidence": [{"ref": r, "statement": "x"} for r in ("EVT-1", "EVT-2", "EVT-3", "SHAP-1")],
        "why_flagged": "wazuh_rule_level and host_cnt_5m raised the score.",
        "recommended_steps": ["x"],
        "attack_techniques": [{"id": "T1110", "name": "Brute Force", "rationale": "x"}],
        "severity": "high",
    }


def test_check_accepts_good_answer():
    assert check(good_answer(), load("ml_ssh_bruteforce")) == []


def test_check_reports_invented_and_missing_evidence():
    answer = good_answer()
    answer["evidence"] = [{"ref": "EVT-9", "statement": "x"}]
    answer["attack_techniques"][0]["id"] = "T9999"
    answer["why_flagged"] = "The incident was flagged due to the following reasons:"
    errors = " ".join(check(answer, load("ml_ssh_bruteforce")))
    for expected in ("unknown evidence ref: EVT-9", "must include EVT-3", "T9999", "wazuh_rule_level"):
        assert expected in errors


def test_retry_tells_the_model_what_was_wrong():
    bad = good_answer()
    bad["evidence"] = bad["evidence"][:2]
    answers = iter([json.dumps(bad), json.dumps(good_answer())])
    seen = []

    def fake(messages):
        seen.append(messages[-1]["content"])
        return next(answers)

    result = explain(load("ml_ssh_bruteforce"), "en", fake)
    assert (result["verification_status"], result["attempts"]) == ("verified", 2)
    assert "EVT-3" in seen[1]


@pytest.mark.parametrize("text,status", [("not json", "failed"), (json.dumps({**good_answer(), "evidence": []}), "unverified")])
def test_gives_up_after_two_retries(text, status):
    result = explain(load("ml_ssh_bruteforce"), "en", lambda _: text)
    assert (result["verification_status"], result["attempts"]) == (status, 3)


def test_log_text_is_only_inside_the_untrusted_block():
    system, user = build_messages(load("nlp_webshell"), "tr")
    assert "whoami" not in system["content"]
    assert "whoami" in user["content"].split("</untrusted_data>")[0]
