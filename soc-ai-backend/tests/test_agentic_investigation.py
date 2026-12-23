from __future__ import annotations

import copy
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.agent_investigator import investigate_incident_agentic
from app.config import Settings
from app.llm_client import LLMResponse, ToolCall
from app.models import Incident
from app.wazuh_adapter import WazuhAdapter


class FakeAgenticIndexer:
    """In-memory Wazuh 5.0 Indexer supporting bool/range/ids/term/match_all queries."""

    def __init__(self) -> None:
        self.docs: dict[tuple[str, str], dict[str, Any]] = {}

    def ensure_soc_indices(self) -> None:
        pass

    def get_doc(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        src = self.docs.get((index_name, doc_id))
        if src is None:
            return None
        return {"_index": index_name, "_id": doc_id, "found": True, "_source": copy.deepcopy(src)}

    def index_doc(self, index_name: str, doc_id: str, body: dict[str, Any], refresh: bool = True) -> dict[str, Any]:
        self.docs[(index_name, doc_id)] = copy.deepcopy(body)
        return {"_index": index_name, "_id": doc_id}

    def search_newest(self, index_pattern: str, query: dict[str, Any], limit: int, page_size: int = 1000) -> list[dict[str, Any]]:
        hits = self.search(index_pattern, query, size=len(self.docs))
        hits.sort(key=lambda h: str(h["_source"].get("@timestamp") or ""))
        return hits[-limit:]

    def update_finding_case(self, backing_index: str, doc_id: str, case_obj: dict[str, Any]) -> dict[str, Any]:
        doc = self.docs.setdefault((backing_index, doc_id), {})
        doc.setdefault("wazuh", {})["case"] = copy.deepcopy(case_obj)
        return {"result": "updated"}

    @staticmethod
    def _match_index(idx: str, pattern: str) -> bool:
        if pattern.endswith("*"):
            p = pattern[:-1]
            return idx.startswith(p) or idx.startswith(f".ds-{p}")
        return idx == pattern

    @staticmethod
    def _get_nested(src: dict[str, Any], dotted: str) -> Any:
        cur: Any = src
        for part in dotted.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    def _matches(self, doc_id: str, src: dict[str, Any], query: dict[str, Any]) -> bool:
        if "match_all" in query:
            return True
        if "ids" in query:
            return doc_id in set(query["ids"].get("values") or [])
        if "term" in query:
            field, expected = next(iter(query["term"].items()))
            return self._get_nested(src, field) == expected
        if "range" in query:
            field, conds = next(iter(query["range"].items()))
            val = self._get_nested(src, field)
            if val is None:
                return False
            if "gte" in conds and str(val) < str(conds["gte"]):
                return False
            if "lte" in conds and str(val) > str(conds["lte"]):
                return False
            return True
        if "bool" in query:
            for sub in query["bool"].get("must") or []:
                if not self._matches(doc_id, src, sub):
                    return False
            return True
        return True

    def search(self, index_pattern: str, query: dict[str, Any], size: int = 500, sort: Any = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for (idx, did), src in self.docs.items():
            if not self._match_index(idx, index_pattern):
                continue
            if self._matches(did, src, query):
                out.append({"_index": idx, "_id": did, "_source": copy.deepcopy(src)})
        return out[:size]


class ScriptedLLMClient:
    """Deterministic mock LLM returning queued LLMResponse objects or raising an exception."""

    def __init__(self, responses: list[LLMResponse] | None = None, fail_with: Exception | None = None) -> None:
        self.responses = list(responses or [])
        self.fail_with = fail_with
        self.calls: list[dict[str, Any]] = []
        self.model = "mock-deepseek-v4-flash"

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str = "auto",
        temperature: float = 0.1,
        max_tokens: int = 1200,
    ) -> LLMResponse:
        self.calls.append({"messages": copy.deepcopy(messages), "has_tools": bool(tools)})
        if self.fail_with is not None:
            raise self.fail_with
        if not self.responses:
            return LLMResponse(content="{}", model=self.model)
        return self.responses.pop(0)


def _seed_ssh_env(idx: FakeAgenticIndexer, cfg: Settings) -> Incident:
    f_idx = ".ds-wazuh-findings-v5-access-management-000001"
    e_idx = ".ds-wazuh-events-v5-system-activity-000001"
    idx.docs[(f_idx, "F-ANCHOR")] = {
        "@timestamp": "2026-12-20T10:05:00.000Z",
        "event": {"action": "ssh_login", "outcome": "success", "original": "Accepted password for svc_ops from 198.51.100.42"},
        "source": {"ip": "198.51.100.42"},
        "wazuh": {
            "agent": {"id": "001", "name": "web-01"},
            "integration": {"name": "sshd", "category": "access-management"},
            "rule": {"id": "r1", "title": "SSH successful login", "level": "critical"},
        },
    }
    # Out-of-cluster post-compromise neighbor event on same host within window
    idx.docs[(e_idx, "E-OUT-01")] = {
        "@timestamp": "2026-12-20T10:06:00.000Z",
        "event": {"action": "file_access", "outcome": "success", "original": "auditd: read /etc/passwd src=198.51.100.42"},
        "source": {"ip": "198.51.100.42"},
        "wazuh": {
            "agent": {"id": "001", "name": "web-01"},
            "integration": {"name": "auditd", "category": "system-activity"},
        },
    }
    inc = Incident(
        id="INC-AGNT0001",
        title="SSH Brute Force",
        summary="Initial grouping summary",
        severity="critical",
        verdict="needs_analyst",
        confidence=0.0,
        rawAlertCount=1,
        sources=["Wazuh"],
        host="web-01",
        hosts=["web-01"],
        sourceIp="198.51.100.42",
        topAlertTypes=["SSH successful login"],
        firstSeen="2026-12-20T10:00:00.000Z",
        lastSeen="2026-12-20T10:05:00.000Z",
        groupingMethod="AlertBERT",
        caseStatus="active",
        anchorFindingId="F-ANCHOR",
        anchorFindingIndex=f_idx,
        memberFindingIds=["F-ANCHOR"],
        updatedAt="2026-12-20T10:05:00.000Z",
    )
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())
    return inc


def test_agentic_3agent_tool_calling_tp_and_verifies_docs() -> None:
    cfg = Settings()
    idx = FakeAgenticIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    inc = _seed_ssh_env(idx, cfg)

    llm = ScriptedLLMClient(
        responses=[
            # Agent 1: Coordinator plan
            LLMResponse(
                content=json.dumps({
                    "hypothesis": "SSH brute force sonrası yetkisiz erişim olasılığı",
                    "questions": ["Küme dışında /etc/passwd erişimi var mı?"],
                    "priority_tools": ["get_incident_alerts", "query_host_timeline"],
                }),
                model="mock-deepseek-v4-flash",
            ),
            # Agent 2 step 1: calls get_incident_alerts + query_host_timeline
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(id="c1", name="get_incident_alerts", arguments={"limit": 10}),
                    ToolCall(id="c2", name="query_host_timeline", arguments={"host": "web-01", "minutes_before": 10, "minutes_after": 10}),
                ],
                model="mock-deepseek-v4-flash",
            ),
            # Agent 2 step 2: finishes with real observed candidate evidence
            LLMResponse(
                content=json.dumps({
                    "findings_summary": "Başarılı SSH girişi sonrası küme dışında /etc/passwd okuma bulundu.",
                    "candidate_evidence": [
                        {"sourceIndex": inc.anchorFindingIndex, "docId": "F-ANCHOR", "reason": "SSH login success"},
                        {"sourceIndex": ".ds-wazuh-events-v5-system-activity-000001", "docId": "E-OUT-01", "reason": "Out-of-cluster /etc/passwd"},
                    ],
                    "attack_indicators": ["SSH success after brute force", "/etc/passwd read"],
                    "benign_indicators": [],
                }),
                model="mock-deepseek-v4-flash",
            ),
            # Agent 3: final verdict
            LLMResponse(
                content=json.dumps({
                    "verdict": "likely_true_positive",
                    "confidence": 0.94,
                    "title": "SSH Yetkisiz Giriş ve Sistem Dosyası Erişimi",
                    "summary": "Başarılı SSH girişi ve hemen ardından /etc/passwd erişimi doğrulandı.",
                    "contradictions": [],
                }),
                model="mock-deepseek-v4-flash",
            ),
        ]
    )

    out = investigate_incident_agentic(inc.id, idx, cfg, adapter=adapter, llm_client=llm)  # type: ignore[arg-type]
    assert out["mode"] == "llm_agentic"
    assert out["toolsCalled"] == ["get_incident_alerts", "query_host_timeline"]
    assert out["verifiedEvidenceCount"] == 2
    assert out["rejectedHallucinatedDocIds"] == []

    saved = out["incident"]
    assert saved["verdict"] == "likely_true_positive"
    assert saved["confidence"] == 0.94
    assert len(saved["agentTrace"]) == 3
    assert saved["caseSyncStatus"] == "synced"
    assert {e["docId"] for e in saved["evidence"]} == {"F-ANCHOR", "E-OUT-01"}

    # Ensure tool result actually passed out-of-cluster event into LLM context
    tool_msgs = [m for m in llm.calls[2]["messages"] if m.get("role") == "tool"]
    assert any("E-OUT-01" in m["content"] for m in tool_msgs)


def test_agentic_rejects_hallucinated_doc_ids() -> None:
    cfg = Settings()
    idx = FakeAgenticIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    inc = _seed_ssh_env(idx, cfg)

    llm = ScriptedLLMClient(
        responses=[
            LLMResponse(content='{"hypothesis": "Check evidence"}', model="mock"),
            LLMResponse(
                content=json.dumps({
                    "findings_summary": "Şüpheli kayıtlar bulundu.",
                    "candidate_evidence": [
                        {"sourceIndex": inc.anchorFindingIndex, "docId": "FAKE-HALLUCINATED-999", "reason": "Made up"},
                        {"sourceIndex": inc.anchorFindingIndex, "docId": "F-ANCHOR", "reason": "Real anchor"},
                    ],
                }),
                model="mock",
            ),
            LLMResponse(
                content=json.dumps({
                    "verdict": "needs_analyst",
                    "confidence": 0.55,
                    "title": "SSH Girişi",
                    "summary": "Uydurma kanıt reddedildi, yalnızca gerçek anchor doğrulandı.",
                }),
                model="mock",
            ),
        ]
    )

    out = investigate_incident_agentic(inc.id, idx, cfg, adapter=adapter, llm_client=llm)  # type: ignore[arg-type]
    assert out["mode"] == "llm_agentic"
    assert "FAKE-HALLUCINATED-999" in out["rejectedHallucinatedDocIds"]
    assert out["verifiedEvidenceCount"] == 1
    assert all(e["docId"] != "FAKE-HALLUCINATED-999" for e in out["incident"]["evidence"])
    assert out["incident"]["agentTrace"][2]["status"] == "warning"


def test_agentic_fp_with_historical_baseline_tool() -> None:
    cfg = Settings()
    idx = FakeAgenticIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    f_idx = ".ds-wazuh-findings-v5-network-activity-000001"
    e_idx = ".ds-wazuh-events-v5-network-activity-000001"
    now_dt = dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=dt.timezone.utc)
    idx.docs[(f_idx, "B-ANCHOR")] = {
        "@timestamp": "2026-12-20T10:00:00.000Z",
        "event": {"action": "alert", "outcome": "success", "original": "Internal backup scan 10.0.1.25 -> 10.0.2.21:445"},
        "source": {"ip": "10.0.1.25"},
        "wazuh": {
            "agent": {"id": "002", "name": "db-01"},
            "integration": {"name": "suricata", "category": "network-activity"},
            "rule": {"id": "s1", "title": "Internal SMB backup scan", "level": "low"},
        },
    }
    for day in range(1, 5):
        ts = (now_dt - dt.timedelta(days=day)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        idx.docs[(e_idx, f"H-DAY-{day}")] = {
            "@timestamp": ts,
            "event": {"action": "flow", "outcome": "success", "original": f"scheduled backup day-{day}"},
            "source": {"ip": "10.0.1.25"},
            "wazuh": {"agent": {"id": "002", "name": "db-01"}, "integration": {"name": "suricata"}},
        }

    inc = Incident(
        id="INC-BKUP0001",
        title="Internal SMB backup scan",
        summary="backup scan",
        severity="low",
        verdict="needs_analyst",
        confidence=0.0,
        rawAlertCount=1,
        sources=["Suricata"],
        host="db-01",
        hosts=["db-01"],
        sourceIp="10.0.1.25",
        topAlertTypes=["Internal SMB backup scan"],
        firstSeen="2026-12-20T10:00:00.000Z",
        lastSeen="2026-12-20T10:00:00.000Z",
        groupingMethod="AlertBERT",
        caseStatus="active",
        anchorFindingId="B-ANCHOR",
        anchorFindingIndex=f_idx,
        memberFindingIds=["B-ANCHOR"],
        updatedAt="2026-12-20T10:00:00.000Z",
    )
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())

    llm = ScriptedLLMClient(
        responses=[
            LLMResponse(content='{"hypothesis": "Düzenli yedekleme baseline kontrolü"}', model="mock"),
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="c1",
                        name="count_similar_past_events",
                        arguments={"source_ip": "10.0.1.25", "host": "db-01", "lookback_days": 30},
                    )
                ],
                model="mock",
            ),
            LLMResponse(
                content=json.dumps({
                    "findings_summary": "Son 30 günde 4 benzer düzenli yedekleme kaydı bulundu.",
                    "candidate_evidence": [
                        {"sourceIndex": f_idx, "docId": "B-ANCHOR", "reason": "Backup alert"},
                        {"sourceIndex": e_idx, "docId": "H-DAY-1", "reason": "Historical baseline"},
                    ],
                    "attack_indicators": [],
                    "benign_indicators": ["4 recurring scheduled backup flows"],
                }),
                model="mock",
            ),
            LLMResponse(
                content=json.dumps({
                    "verdict": "likely_false_positive",
                    "confidence": 0.91,
                    "title": "Zamanlanmış İç Ağ Yedekleme Taraması",
                    "summary": "Son 30 günde 4 düzenli yedekleme kaydı ile örtüştü.",
                }),
                model="mock",
            ),
        ]
    )

    out = investigate_incident_agentic(inc.id, idx, cfg, adapter=adapter, llm_client=llm)  # type: ignore[arg-type]
    assert out["mode"] == "llm_agentic"
    assert out["toolsCalled"] == ["count_similar_past_events"]
    assert out["incident"]["verdict"] == "likely_false_positive"
    assert out["incident"]["caseStatus"] == "acknowledged"
    assert out["verifiedEvidenceCount"] >= 2
    ev_ids = {e["docId"] for e in out["incident"]["evidence"]}
    assert {"B-ANCHOR", "H-DAY-1"}.issubset(ev_ids)
    tool_msgs = [m for m in llm.calls[2]["messages"] if m.get("role") == "tool"]
    assert '"historicalCount": 4' in tool_msgs[0]["content"]


def test_agentic_llm_failure_clean_fallback_preserves_analyst_state() -> None:
    cfg = Settings()
    idx = FakeAgenticIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    inc = _seed_ssh_env(idx, cfg)
    inc.analystDecision = "true_positive"
    inc.analystNote = "Analist onayli - asla kaybetme"
    inc.caseStatus = "acknowledged"
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())

    failing_llm = ScriptedLLMClient(fail_with=RuntimeError("Simulated DeepInfra 503"))
    out = investigate_incident_agentic(inc.id, idx, cfg, adapter=adapter, llm_client=failing_llm)  # type: ignore[arg-type]

    assert out["mode"] == "fallback"
    saved = out["incident"]
    assert saved["analystDecision"] == "true_positive"
    assert saved["analystNote"] == "Analist onayli - asla kaybetme"
    assert saved["caseStatus"] == "acknowledged"
    assert out["verifiedEvidenceCount"] == 1
    assert saved["agentTrace"][0]["status"] == "warning"


def test_get_incident_alerts_prioritizes_critical_high_over_early_noise() -> None:
    from app.agent_tools import AgentToolExecutor

    cfg = Settings()
    idx = FakeAgenticIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    f_idx = ".ds-wazuh-findings-v5-applications-000001"
    base_dt = dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=dt.timezone.utc)
    member_ids: list[str] = []

    for i in range(35):
        did = f"DIRB-{i:02d}"
        member_ids.append(did)
        idx.docs[(f_idx, did)] = {
            "@timestamp": (base_dt + dt.timedelta(seconds=i * 5)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "event": {"action": "http_request", "outcome": "failure", "original": f"GET /test_{i} 404"},
            "source": {"ip": "203.0.113.17"},
            "wazuh": {
                "agent": {"id": "001", "name": "web-01"},
                "integration": {"name": "nginx", "category": "applications"},
                "rule": {"id": "d1", "title": "Web directory scan", "level": "medium"},
            },
        }
    for did, sev, title, sec in [
        ("WEB-POST", "high", "PHP Webshell Upload", 200),
        ("WEB-CRIT", "critical", "Webshell Execution", 220),
    ]:
        member_ids.append(did)
        idx.docs[(f_idx, did)] = {
            "@timestamp": (base_dt + dt.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "event": {"action": "http_request", "outcome": "success", "original": "POST /uploads/cmd.php 200"},
            "source": {"ip": "203.0.113.17"},
            "wazuh": {
                "agent": {"id": "001", "name": "web-01"},
                "integration": {"name": "suricata", "category": "network-activity"},
                "rule": {"id": did, "title": title, "level": sev},
            },
        }

    inc = Incident(
        id="INC-PRIO0001",
        title="Web attack",
        summary="web",
        severity="critical",
        verdict="needs_analyst",
        confidence=0.0,
        rawAlertCount=len(member_ids),
        sources=["Wazuh", "Suricata"],
        host="web-01",
        hosts=["web-01"],
        sourceIp="203.0.113.17",
        firstSeen="2026-12-20T10:00:00.000Z",
        lastSeen="2026-12-20T10:03:40.000Z",
        groupingMethod="AlertBERT",
        caseStatus="active",
        anchorFindingId="WEB-CRIT",
        anchorFindingIndex=f_idx,
        memberFindingIds=member_ids,
        updatedAt="2026-12-20T10:03:40.000Z",
    )
    executor = AgentToolExecutor(adapter, inc)
    parsed = json.loads(executor.execute("get_incident_alerts", {"limit": 10}))
    returned_ids = {a["docId"] for a in parsed["alerts"]}
    assert "WEB-POST" in returned_ids
    assert "WEB-CRIT" in returned_ids
    assert sum(parsed["titleCounts"].values()) == 37


def test_tool_executor_deduplicates_identical_calls() -> None:
    from app.agent_tools import AgentToolExecutor

    cfg = Settings()
    idx = FakeAgenticIndexer()
    inc = _seed_ssh_env(idx, cfg)
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    call_counter = {"n": 0}
    orig_fetch = adapter.fetch_events_by_ip

    def _counting_fetch(source_ip: str, size: int = 100) -> list[dict[str, Any]]:
        call_counter["n"] += 1
        return orig_fetch(source_ip, size=size)

    adapter.fetch_events_by_ip = _counting_fetch  # type: ignore[method-assign]
    executor = AgentToolExecutor(adapter, inc)

    res1 = json.loads(executor.execute("query_ip_events", {"source_ip": "198.51.100.42", "limit": 10}))
    res2 = json.loads(executor.execute("query_ip_events", {"source_ip": "198.51.100.42", "limit": 10}))
    assert "cached" not in res1
    assert res2.get("cached") is True
    assert call_counter["n"] == 1
