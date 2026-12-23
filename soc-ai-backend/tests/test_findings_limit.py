from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import json

import httpx

from app.case_opener import run_grouping_to_cases
from app.config import Settings
from app.indexer_client import WazuhIndexerClient
from test_integration_hardening import FakeIndexer, _wcs_finding


def _add(idx: FakeIndexer, doc_id: str, ts: str, title: str = "SSH authentication failure") -> None:
    index_name, did, src = _wcs_finding(doc_id, title, "high", ts)
    idx.docs[(index_name, did)] = src


def _group(idx: FakeIndexer, cfg: Settings) -> dict:
    return run_grouping_to_cases(idx, cfg, grouper_mode="baseline")  # type: ignore[arg-type]


def _cases(idx: FakeIndexer) -> list[str]:
    return sorted(did for (_, did), src in idx.docs.items() if (src.get("wazuh") or {}).get("case"))


def test_search_newest_pages_through_all_results_and_closes_scroll() -> None:
    docs = [{"_id": f"d{i}", "_source": {"@timestamp": i}} for i in range(2500)][::-1]
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(f"{req.method} {req.url.path}")
        if req.method == "DELETE":
            return httpx.Response(200, json={})
        body = json.loads(req.content)
        start = int(body["scroll_id"]) if "scroll_id" in body else 0
        return httpx.Response(
            200, json={"_scroll_id": str(start + 1000), "hits": {"hits": docs[start : start + 1000]}}
        )

    client = WazuhIndexerClient(Settings())
    client.client = httpx.Client(base_url="http://test", transport=httpx.MockTransport(handler))

    everything = client.search_newest("f-*", {"match_all": {}}, limit=5000)
    assert [h["_id"] for h in everything] == [f"d{i}" for i in range(2500)]
    assert calls[-1] == "DELETE /_search/scroll"

    newest = client.search_newest("f-*", {"match_all": {}}, limit=1200)
    assert [h["_id"] for h in newest] == [f"d{i}" for i in range(1300, 2500)]


def test_new_alert_is_grouped_when_old_alerts_exceed_the_limit() -> None:
    cfg = Settings()
    cfg.max_findings = 5
    idx = FakeIndexer()
    for i in range(10):
        _add(idx, f"OLD{i}", f"2026-12-01T10:00:{i:02d}Z")
    _add(idx, "NEW", "2026-12-20T10:00:00Z")
    res = _group(idx, cfg)
    assert "NEW" in res["incidents"][0]["memberFindingIds"]


def test_incident_keeps_members_decision_and_case_when_old_alerts_leave_the_window() -> None:
    cfg = Settings()
    cfg.max_findings = 4
    idx = FakeIndexer()
    for i in range(4):
        _add(idx, f"A{i}", f"2026-12-20T10:00:0{i}Z")
    first = _group(idx, cfg)["incidents"][0]
    saved = idx.docs[(cfg.incidents_index, first["id"])]
    saved["analystDecision"] = "true_positive"
    cases_before = _cases(idx)

    for i in range(4, 7):
        _add(idx, f"A{i}", f"2026-12-20T10:00:0{i}Z")
    res = _group(idx, cfg)
    assert [i["id"] for i in res["incidents"]] == [first["id"]]
    inc = res["incidents"][0]
    assert inc["memberFindingIds"] == [f"A{i}" for i in range(7)]
    assert inc["rawAlertCount"] == 7
    assert inc["firstSeen"] == first["firstSeen"]
    assert inc["analystDecision"] == "true_positive"
    assert _cases(idx) == cases_before, "a second wazuh.case must not be opened"


def test_same_host_and_ip_later_does_not_overwrite_an_old_incident() -> None:
    cfg = Settings()
    cfg.max_findings = 2
    idx = FakeIndexer()
    for i in range(2):
        _add(idx, f"OLD{i}", f"2026-12-01T10:00:0{i}Z")
    old = _group(idx, cfg)["incidents"][0]
    idx.docs[(cfg.incidents_index, old["id"])]["analystDecision"] = "false_positive"

    for i in range(2):
        _add(idx, f"NEW{i}", f"2026-12-20T10:00:0{i}Z")
    new = _group(idx, cfg)["incidents"][0]
    assert new["id"] != old["id"]
    assert new["analystDecision"] == "pending"
    assert idx.docs[(cfg.incidents_index, old["id"])]["analystDecision"] == "false_positive"
    assert _group(idx, cfg)["incidents"][0]["id"] == new["id"], "ids must be stable across runs"
