from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.case_opener import run_grouping_to_cases
from app.config import Settings
from app.grouper import detect_mixed_cluster, group_alerts, resolve_stable_incident_id
from app.models import CanonicalAlert, EvidenceItem, Incident
from app.semantic_tokens import map_aitads_record_to_token, map_canonical_alert_to_token
from app.wazuh_adapter import WazuhAdapter


class FakeIndexer:
    """In-memory fake Wazuh 5.0 Indexer to test conflict, cap, and reconciliation guarantees."""

    def __init__(self) -> None:
        self.docs: dict[tuple[str, str], dict[str, Any]] = {}
        self.fail_case_update: bool = False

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

    def search(self, index_pattern: str, query: dict[str, Any], size: int = 500, sort: Any = None) -> list[dict[str, Any]]:
        results = []
        for (idx, did), src in self.docs.items():
            if index_pattern.endswith("*"):
                prefix = index_pattern[:-1]
                if not (idx.startswith(prefix) or idx.startswith(f".ds-{prefix}")):
                    continue
            elif idx != index_pattern:
                continue
            if "term" in query:
                field, expected = next(iter(query["term"].items()))
                if src.get(field) != expected:
                    continue
            results.append({"_index": idx, "_id": did, "_source": copy.deepcopy(src)})
        return results[:size]

    def search_newest(self, index_pattern: str, query: dict[str, Any], limit: int, page_size: int = 1000) -> list[dict[str, Any]]:
        hits = self.search(index_pattern, query, size=len(self.docs))
        hits.sort(key=lambda h: str(h["_source"].get("@timestamp") or ""))
        return hits[-limit:]

    def update_finding_case(self, backing_index: str, doc_id: str, case_obj: dict[str, Any]) -> dict[str, Any]:
        if self.fail_case_update:
            raise RuntimeError("Simulated Wazuh Indexer write outage")
        doc = self.docs.setdefault((backing_index, doc_id), {})
        doc.setdefault("wazuh", {})["case"] = copy.deepcopy(case_obj)
        return {"result": "updated"}


def _alert(
    alert_id: str,
    title: str = "SSH authentication failure",
    severity: str = "high",
    score: float = 0.80,
    ts: str = "2026-12-20T10:00:00Z",
    source: str = "Wazuh",
    index: str = ".ds-wazuh-findings-v5-access-management-000001",
) -> CanonicalAlert:
    return CanonicalAlert(
        alertId=alert_id,
        sourceIndex=index,
        timestamp=ts,
        source=source,  # type: ignore[arg-type]
        alertTypeKey="test:1",
        title=title,
        severity=severity,  # type: ignore[arg-type]
        severityScore=score,
        host="web-01",
        agentId="001",
        sourceIp="198.51.100.10",
    )


def _incident(inc_id: str, anchor: CanonicalAlert, members: list[str], mixed: bool = False) -> Incident:
    return Incident(
        id=inc_id,
        title="Test Incident",
        summary="Test summary for adapter verification.",
        severity=anchor.severity,
        verdict="likely_true_positive",
        confidence=0.90,
        rawAlertCount=len(members),
        sources=["Wazuh"],
        host=anchor.host,
        sourceIp=anchor.sourceIp,
        firstSeen=anchor.timestamp,
        lastSeen=anchor.timestamp,
        groupingMethod="AlertBERT",
        caseStatus="active",
        anchorFindingId=anchor.alertId,
        anchorFindingIndex=anchor.sourceIndex,
        memberFindingIds=members,
        mixedClusterWarning=mixed,
        mixedClusterReason="Kümede saldırı ve normal-benzeri tipler karışık" if mixed else None,
        updatedAt=anchor.timestamp,
        evidence=[
            EvidenceItem(
                id="EV-1",
                sourceIndex=anchor.sourceIndex,
                docId=anchor.alertId,
                timestamp=anchor.timestamp,
                source=anchor.source,
                summary="verified finding",
                verified=True,
            )
        ],
    )


def test_deterministic_anchor_order() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]
    f_low = _alert("F1", severity="low", score=0.3, ts="2026-12-20T09:00:00Z")
    f_high_late = _alert("F2", severity="high", score=0.8, ts="2026-12-20T10:05:00Z")
    f_high_early_b = _alert("F4", severity="high", score=0.8, ts="2026-12-20T10:00:00Z")
    f_high_early_a = _alert("F3", severity="high", score=0.8, ts="2026-12-20T10:00:00Z")

    chosen, conflict = adapter.select_anchor_finding(
        [f_low, f_high_late, f_high_early_b, f_high_early_a], "INC-AAAA1111"
    )
    assert not conflict
    assert chosen.alertId == "F3"


def test_shared_finding_two_incidents_zero_data_loss() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    f1 = _alert("F1", severity="critical", score=0.95)
    f2 = _alert("F2", severity="high", score=0.80)
    idx.docs[(f1.sourceIndex, f1.alertId)] = {"@timestamp": f1.timestamp}
    idx.docs[(f2.sourceIndex, f2.alertId)] = {"@timestamp": f2.timestamp}

    # Incident A anchors on F1 and receives an analyst comment
    inc_a = _incident("INC-AAAA1111", f1, ["F1"])
    status_a, err_a = adapter.sync_incident_case(inc_a, verified_count=1)
    assert status_a == "synced" and err_a is None
    fb_status, _ = adapter.sync_analyst_feedback(inc_a, "acknowledged", "True Positive onaylandi.", author="analyst")
    assert fb_status == "synced"

    # Incident B contains [F1, F2] -> MUST skip F1 (zero overwrite!) and anchor on F2
    chosen_b, conflict_b = adapter.select_anchor_finding([f1, f2], "INC-BBBB2222")
    assert not conflict_b
    assert chosen_b.alertId == "F2"
    inc_b = _incident("INC-BBBB2222", chosen_b, ["F1", "F2"])
    status_b, _ = adapter.sync_incident_case(inc_b, verified_count=1)
    assert status_b == "synced"

    # Incident C contains ONLY [F1] -> MUST report conflict_skipped, F1 untouched!
    chosen_c, conflict_c = adapter.select_anchor_finding([f1], "INC-CCCC3333")
    assert conflict_c is True
    inc_c = _incident("INC-CCCC3333", chosen_c, ["F1"])
    status_c, _ = adapter.sync_incident_case(inc_c, verified_count=1, anchor_conflict=conflict_c)
    assert status_c == "conflict_skipped"

    # Verify Incident A's case & analyst comment on F1 are 100% intact
    f1_case = adapter.read_finding_case(f1.sourceIndex, f1.alertId)
    assert f1_case is not None
    assert "INC-AAAA1111" in f1_case["tags"]
    assert f1_case["status"] == "acknowledged"
    assert any("True Positive onaylandi" in c["comment"] for c in f1_case["comments"])

    # Verify Incident B owns F2 cleanly
    f2_case = adapter.read_finding_case(f2.sourceIndex, f2.alertId)
    assert f2_case is not None
    assert "INC-BBBB2222" in f2_case["tags"]


def test_regrouping_incident_id_stability() -> None:
    existing = [
        {
            "id": "INC-STABLE01",
            "anchorFindingId": "F1",
            "memberFindingIds": ["F1", "F2", "F3", "F4"],
            "analystDecision": "true_positive",
        }
    ]
    # New group adds F5 and F6 -> Jaccard = 4/6 = 0.67 >= 0.50 -> keeps INC-STABLE01
    sid, matched = resolve_stable_incident_id(
        ["F1", "F2", "F3", "F4", "F5", "F6"], "INC-NEW99999", existing
    )
    assert sid == "INC-STABLE01"
    assert matched is not None and matched["analystDecision"] == "true_positive"

    # New group has disjoint findings -> gets new ID
    sid2, matched2 = resolve_stable_incident_id(["F9", "F10"], "INC-NEW88888", existing)
    assert sid2 == "INC-NEW88888"
    assert matched2 is None


def test_source_of_truth_and_reconciliation() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    f1 = _alert("F1", severity="critical", score=0.95)
    idx.docs[(f1.sourceIndex, f1.alertId)] = {"@timestamp": f1.timestamp}
    inc = _incident("INC-SYNC0001", f1, ["F1"])
    inc.analystDecision = "true_positive"
    inc.analystNote = "Engellendi"

    # Simulate Wazuh Case write outage
    idx.fail_case_update = True
    st, err = adapter.sync_analyst_feedback(inc, "acknowledged", "True Positive onaylandi. Not: Engellendi")
    assert st == "pending_retry"
    assert err is not None
    inc.caseSyncStatus = st
    inc.caseSyncError = err
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())

    # Recover Indexer & reconcile
    idx.fail_case_update = False
    rec = adapter.reconcile_pending_cases()
    assert rec["checked"] == 1
    assert rec["reconciled"] == 1
    assert rec["stillPending"] == 0

    saved_inc = idx.get_doc(cfg.incidents_index, inc.id)
    assert saved_inc is not None and saved_inc["_source"]["caseSyncStatus"] == "synced"
    f1_case = adapter.read_finding_case(f1.sourceIndex, f1.alertId)
    assert f1_case is not None and f1_case["status"] == "acknowledged"


def test_twenty_comment_cap_preserves_analyst_notes() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    f1 = _alert("F1")
    idx.docs[(f1.sourceIndex, f1.alertId)] = {"@timestamp": f1.timestamp}
    inc = _incident("INC-CAP00001", f1, ["F1"])

    adapter.sync_incident_case(inc, verified_count=1)
    adapter.sync_analyst_feedback(inc, "acknowledged", "Kritik analist notu - ASLA SILME", author="analyst")

    # Push 25 more automated agent updates
    for i in range(25):
        inc.rawAlertCount = i + 2
        st, _ = adapter.sync_incident_case(inc, verified_count=1)
        assert st == "synced"

    case_obj = adapter.read_finding_case(f1.sourceIndex, f1.alertId)
    assert case_obj is not None
    assert len(case_obj["comments"]) == 20
    assert any("Kritik analist notu - ASLA SILME" in c["comment"] for c in case_obj["comments"])
    assert any("26 -> 1 alarm" in c["comment"] for c in case_obj["comments"])


def test_mixed_cluster_warning_propagated_to_wazuh_case() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    a_atk = _alert("F1", title="SSH authentication failure for admin", severity="high", score=0.80)
    a_ben = _alert("F2", title="Dovecot IMAP login normal mail activity", severity="low", score=0.20)
    idx.docs[(a_atk.sourceIndex, a_atk.alertId)] = {"@timestamp": a_atk.timestamp}
    idx.docs[(a_ben.sourceIndex, a_ben.alertId)] = {"@timestamp": a_ben.timestamp}

    is_mixed, reason = detect_mixed_cluster([a_atk, a_ben])
    assert is_mixed is True and reason is not None

    inc = _incident("INC-MIX00001", a_atk, ["F1", "F2"], mixed=True)
    inc.mixedClusterReason = reason
    st, _ = adapter.sync_incident_case(inc, verified_count=1)
    assert st == "synced"

    case_obj = adapter.read_finding_case(a_atk.sourceIndex, a_atk.alertId)
    assert case_obj is not None
    assert "mixed-cluster" in case_obj["tags"]
    assert any("Karisik kume" in c["comment"] for c in case_obj["comments"])


def test_regrouping_two_overlapping_old_incidents_deterministic_tiebreak() -> None:
    # Exact tie: both old incidents have Jaccard = 2/4 = 0.50 and no anchor hit.
    inc_b = {
        "id": "INC-BBBB2222",
        "anchorFindingId": "X1",
        "memberFindingIds": ["F1", "F2"],
    }
    inc_a = {
        "id": "INC-AAAA1111",
        "anchorFindingId": "Y1",
        "memberFindingIds": ["F3", "F4"],
    }
    new_members = ["F1", "F2", "F3", "F4"]

    # Regardless of input order, lexicographically smallest incident_id wins.
    sid_1, _ = resolve_stable_incident_id(new_members, "INC-NEW00001", [inc_b, inc_a])
    sid_2, _ = resolve_stable_incident_id(new_members, "INC-NEW00001", [inc_a, inc_b])
    assert sid_1 == "INC-AAAA1111"
    assert sid_2 == "INC-AAAA1111"

    # Higher Jaccard beats lexicographically smaller incident_id (no anchor hit).
    inc_b_higher = {
        "id": "INC-BBBB2222",
        "anchorFindingId": "X1",
        "memberFindingIds": ["F1", "F2", "F3"],  # Jaccard = 3/4 = 0.75
    }
    sid_3, _ = resolve_stable_incident_id(new_members, "INC-NEW00001", [inc_a, inc_b_higher])
    assert sid_3 == "INC-BBBB2222"


def test_histogram_grouper_mode_selectable() -> None:
    alerts = [
        _alert("F1", title="SSH authentication failure for admin", severity="high", score=0.80, ts="2026-12-20T10:00:00Z"),
        _alert("F2", title="SSH authentication failure for root", severity="high", score=0.82, ts="2026-12-20T10:00:10Z"),
        _alert("F3", title="Dovecot IMAP login normal mail activity", severity="low", score=0.20, ts="2026-12-20T10:00:15Z"),
    ]
    g_run1 = group_alerts(alerts, mode="histogram")
    g_run2 = group_alerts(alerts, mode="histogram")

    assert len(g_run1) >= 1
    assert all(g.grouping_method == "Token-Histogram (eğitimsiz, deterministik)" for g in g_run1)
    assert [(g.incident_id, [a.alertId for a in g.alerts]) for g in g_run1] == [
        (g.incident_id, [a.alertId for a in g.alerts]) for g in g_run2
    ]
    assert sum(len(g.alerts) for g in g_run1) == len(alerts)

    # Confirm baseline mode remains independently selectable.
    g_base = group_alerts(alerts, mode="baseline")
    assert len(g_base) == 1
    assert g_base[0].grouping_method == "Entity Korelasyonu (baseline)"


def _wcs_finding(
    doc_id: str,
    title: str,
    level: str,
    ts: str,
    host: str = "web-01",
    source_ip: str = "198.51.100.42",
    integration: str = "sshd",
    action: str = "ssh_login",
    category: str = "authentication",
    index: str = ".ds-wazuh-findings-v5-access-management-000001",
) -> tuple[str, str, dict[str, Any]]:
    return (
        index,
        doc_id,
        {
            "@timestamp": ts,
            "event": {
                "action": action,
                "category": [category],
                "kind": "event",
                "outcome": "failure",
                "original": f"{host} {integration}: {title} from {source_ip}",
            },
            "source": {"ip": source_ip},
            "destination": {"ip": "10.0.1.11", "port": 22},
            "wazuh": {
                "agent": {"id": "001", "name": host, "host": {"hostname": host}},
                "integration": {"name": integration, "category": "access-management"},
                "rule": {"id": f"rule-{doc_id}", "title": title, "level": level},
            },
        },
    )


def test_grouping_to_cases_idempotent_no_duplicate_comments_and_preserves_analyst_state() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    for entry in [
        _wcs_finding("F1", "SSH authentication failure for admin", "high", "2026-12-20T10:00:00Z"),
        _wcs_finding("F2", "SSH authentication failure for root", "high", "2026-12-20T10:00:10Z"),
        _wcs_finding("F3", "SSH successful login following multiple failures", "critical", "2026-12-20T10:00:30Z"),
    ]:
        idx.docs[(entry[0], entry[1])] = entry[2]

    # Run #1: grouping -> SoT -> anchor wazuh.case (no agent involved)
    res1 = run_grouping_to_cases(idx, cfg, grouper_mode="histogram", adapter=adapter)  # type: ignore[arg-type]
    assert res1["incidentCount"] == 1
    assert res1["casesSynced"] == 1
    assert res1["casesPendingRetry"] == 0
    inc1 = res1["incidents"][0]
    assert inc1["agentTrace"] == []
    assert inc1["caseSyncStatus"] == "synced"

    case_docs_1 = [
        (k, v["wazuh"]["case"])
        for k, v in idx.docs.items()
        if k[0].startswith(".ds-wazuh-findings-v5-") and ((v.get("wazuh") or {}).get("case"))
    ]
    assert len(case_docs_1) == 1
    anchor_key, case_1 = case_docs_1[0]
    assert len(case_1["comments"]) == 1
    c_text = case_1["comments"][0]["comment"]
    assert f"[{inc1['id']}]" in c_text
    assert "3 alarm" in c_text
    assert "Hostlar: web-01" in c_text
    assert "Zaman: 2026-12-20T10:00:00Z - 2026-12-20T10:00:30Z" in c_text
    assert "Severity: critical" in c_text
    assert "Turler:" in c_text

    # Apply analyst decision & note on both SoT and wazuh.case
    saved_inc = Incident.model_validate(idx.get_doc(cfg.incidents_index, inc1["id"])["_source"])  # type: ignore[index]
    saved_inc.analystDecision = "true_positive"
    saved_inc.analystNote = "Onaylandi - kritik"
    saved_inc.caseStatus = "acknowledged"
    idx.index_doc(cfg.incidents_index, saved_inc.id, saved_inc.model_dump())
    st_fb, _ = adapter.sync_analyst_feedback(
        saved_inc, "acknowledged", "Analist karari: True Positive. Not: Onaylandi - kritik"
    )
    assert st_fb == "synced"
    comment_count_before_rerun = len(idx.docs[anchor_key]["wazuh"]["case"]["comments"])
    assert comment_count_before_rerun == 2

    # Run #2: re-run grouping on identical findings
    res2 = run_grouping_to_cases(idx, cfg, grouper_mode="histogram", adapter=adapter)  # type: ignore[arg-type]
    assert res2["incidentCount"] == 1
    inc2 = res2["incidents"][0]
    assert inc2["id"] == inc1["id"]
    assert inc2["analystDecision"] == "true_positive"
    assert inc2["analystNote"] == "Onaylandi - kritik"
    assert inc2["caseStatus"] == "acknowledged"

    case_docs_2 = [
        (k, v["wazuh"]["case"])
        for k, v in idx.docs.items()
        if k[0].startswith(".ds-wazuh-findings-v5-") and ((v.get("wazuh") or {}).get("case"))
    ]
    assert len(case_docs_2) == 1
    case_2 = case_docs_2[0][1]
    assert case_2["status"] == "acknowledged"
    assert len(case_2["comments"]) == comment_count_before_rerun
    assert any("Onaylandi - kritik" in c["comment"] for c in case_2["comments"])


def test_grouping_to_cases_pending_retry_and_reconcile() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    for entry in [
        _wcs_finding("M1", "SSH authentication failure for admin", "high", "2026-12-20T11:00:00Z", host="mail-01"),
        _wcs_finding(
            "M2",
            "Dovecot IMAP login normal mail activity",
            "low",
            "2026-12-20T11:00:10Z",
            host="mail-01",
            integration="dovecot",
            action="mail_login",
            category="email",
        ),
    ]:
        idx.docs[(entry[0], entry[1])] = entry[2]

    # Simulate Wazuh Case write outage during grouping
    idx.fail_case_update = True
    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline", adapter=adapter)  # type: ignore[arg-type]
    assert res["incidentCount"] == 1
    assert res["casesSynced"] == 0
    assert res["casesPendingRetry"] == 1
    inc = res["incidents"][0]
    assert inc["caseSyncStatus"] == "pending_retry"
    assert inc["caseSyncError"] is not None
    assert adapter.read_finding_case(inc["anchorFindingIndex"], inc["anchorFindingId"]) is None

    # Recover Indexer & reconcile
    idx.fail_case_update = False
    rec = adapter.reconcile_pending_cases()
    assert rec["checked"] == 1
    assert rec["reconciled"] == 1
    assert rec["stillPending"] == 0

    reloaded = idx.get_doc(cfg.incidents_index, inc["id"])
    assert reloaded is not None and reloaded["_source"]["caseSyncStatus"] == "synced"
    case_obj = adapter.read_finding_case(inc["anchorFindingIndex"], inc["anchorFindingId"])
    assert case_obj is not None
    assert len(case_obj["comments"]) == 1
    assert f"[{inc['id']}]" in case_obj["comments"][0]["comment"]
    assert "Karisik kume" in case_obj["comments"][0]["comment"]
    assert "mixed-cluster" in case_obj["tags"]


def test_semantic_token_ignores_hostname_in_log() -> None:
    dovecot_web_host = CanonicalAlert(
        alertId="H1",
        sourceIndex=".ds-wazuh-findings-v5-access-management-000001",
        timestamp="2026-12-20T11:00:10Z",
        source="Wazuh",
        alertTypeKey="wazuh:mail",
        title="Dovecot IMAP login normal mail activity",
        severity="low",
        severityScore=0.30,
        host="web-01",
        agentId="001",
        sourceIp="198.51.100.42",
        category="email",
        action="mail_login",
        original="web-01 dovecot: Dovecot IMAP login normal mail activity",
    )
    assert map_canonical_alert_to_token(dovecot_web_host) == "wazuh:mail_activity"

    clamav_mail_host = {
        "rule": {"description": "ClamAV database update", "groups": ["clamav"]},
        "decoder": {"name": "freshclam"},
        "predecoder": {"hostname": "taylorcruz-mail"},
        "location": "/var/log/clamav/freshclam.log",
        "full_log": "Jan 14 10:00:00 taylorcruz-mail freshclam[123]: ClamAV update",
    }
    assert map_aitads_record_to_token(clamav_mail_host) == "wazuh:av_activity"

    ssh_web_host = CanonicalAlert(
        alertId="H2",
        sourceIndex=".ds-wazuh-findings-v5-access-management-000001",
        timestamp="2026-12-20T11:00:00Z",
        source="Wazuh",
        alertTypeKey="wazuh:ssh",
        title="SSH authentication failure for admin",
        severity="high",
        severityScore=0.80,
        host="web-01",
        agentId="001",
        sourceIp="198.51.100.42",
        category="authentication",
        action="ssh_login",
        original="web-01 sshd: Failed password for invalid user admin",
    )
    assert map_canonical_alert_to_token(ssh_web_host) == "wazuh:ssh_auth_fail"

    nginx_web_log = CanonicalAlert(
        alertId="H3",
        sourceIndex=".ds-wazuh-findings-v5-applications-000001",
        timestamp="2026-12-20T11:01:00Z",
        source="Wazuh",
        alertTypeKey="wazuh:nginx",
        title="HTTP request logged",
        severity="low",
        severityScore=0.30,
        host="app-01",
        agentId="002",
        sourceIp="203.0.113.10",
        category="applications",
        action="http_request",
        original='nginx: 203.0.113.10 - "GET /index.html HTTP/1.1" 200',
    )
    assert map_canonical_alert_to_token(nginx_web_log) == "wazuh:web_access"


def test_merge_preserves_old_incident_hides_closes_case_upgrades_severity_and_carries_decision() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    # 3 findings from same (web-01, 198.51.100.42) that baseline groups into ONE merged cluster.
    for entry in [
        _wcs_finding("S1", "SSH authentication failure for admin", "high", "2026-12-20T12:00:00Z"),
        _wcs_finding("S2", "SSH authentication failure for root", "high", "2026-12-20T12:00:10Z"),
        _wcs_finding("S3", "SSH successful login following multiple failures", "critical", "2026-12-20T12:00:30Z"),
    ]:
        idx.docs[(entry[0], entry[1])] = entry[2]

    # Pre-existing unmerged incidents:
    # - INC-OLDHIGH (2 alerts, high, pending)
    # - INC-OLDCRIT (1 alert, critical, true_positive + note)
    f_high = _alert("S1", severity="high", score=0.80, ts="2026-12-20T12:00:00Z")
    f_crit = _alert("S3", severity="critical", score=0.95, ts="2026-12-20T12:00:30Z")
    inc_high = _incident("INC-OLDHIGH", f_high, ["S1", "S2"])
    inc_crit = _incident("INC-OLDCRIT", f_crit, ["S3"])
    inc_crit.analystDecision = "true_positive"
    inc_crit.analystNote = "Kritik SSH giris onaylandi"
    inc_crit.caseStatus = "acknowledged"
    idx.index_doc(cfg.incidents_index, inc_high.id, inc_high.model_dump())
    idx.index_doc(cfg.incidents_index, inc_crit.id, inc_crit.model_dump())
    adapter.sync_grouping_case(inc_high)
    adapter.sync_grouping_case(inc_crit)

    # Run #1: merges INC-OLDCRIT into INC-OLDHIGH
    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline", adapter=adapter)  # type: ignore[arg-type]
    assert res["incidentCount"] == 1
    assert res["mergedCount"] == 1
    assert res["mergeConflicts"] == 0

    surviving = idx.get_doc(cfg.incidents_index, "INC-OLDHIGH")
    assert surviving is not None
    s_src = surviving["_source"]
    assert s_src["severity"] == "critical"
    assert s_src["mergedInto"] is None
    assert s_src["mergedFrom"] == ["INC-OLDCRIT"]
    assert s_src["analystDecision"] == "true_positive"
    assert "Kritik SSH giris onaylandi" in (s_src["analystNote"] or "")
    assert s_src["caseStatus"] == "acknowledged"
    assert s_src["mergeConflictWarning"] is False

    surv_case = adapter.read_finding_case(f_high.sourceIndex, f_high.alertId)
    assert surv_case is not None
    assert surv_case["severity"] == "critical"
    assert surv_case["priority"] == "urgent"
    assert surv_case["status"] == "acknowledged"
    assert any("Kritik SSH giris onaylandi" in c["comment"] for c in surv_case["comments"])

    # Absorbed incident is NOT deleted, marked mergedInto, and its case is closed.
    absorbed = idx.get_doc(cfg.incidents_index, "INC-OLDCRIT")
    assert absorbed is not None
    a_src = absorbed["_source"]
    assert a_src["mergedInto"] == "INC-OLDHIGH"
    assert a_src["caseStatus"] == "completed"
    assert a_src["analystDecision"] == "true_positive"
    assert a_src["analystNote"] == "Kritik SSH giris onaylandi"

    abs_case = adapter.read_finding_case(f_crit.sourceIndex, f_crit.alertId)
    assert abs_case is not None
    assert abs_case["status"] == "completed"
    assert "merged" in abs_case["tags"]
    assert any("INC-OLDHIGH ile birleştirildi" in c["comment"] for c in abs_case["comments"])
    surv_comment_cnt = len(surv_case["comments"])
    abs_comment_cnt = len(abs_case["comments"])

    # Run #2: idempotent — zero duplicate comments and merged incident ignored
    res2 = run_grouping_to_cases(idx, cfg, grouper_mode="baseline", adapter=adapter)  # type: ignore[arg-type]
    assert res2["incidentCount"] == 1
    assert res2["mergedCount"] == 0
    assert len(adapter.read_finding_case(f_high.sourceIndex, f_high.alertId)["comments"]) == surv_comment_cnt  # type: ignore[index]
    assert len(adapter.read_finding_case(f_crit.sourceIndex, f_crit.alertId)["comments"]) == abs_comment_cnt  # type: ignore[index]

    # Verify list helper hides merged incidents by default
    from app import main as app_main

    orig_idx = app_main.indexer
    try:
        app_main.indexer = idx  # type: ignore[assignment]
        visible = [i.id for i in app_main._load_incidents(include_merged=False)]
        all_ids = [i.id for i in app_main._load_incidents(include_merged=True)]
        assert visible == ["INC-OLDHIGH"]
        assert set(all_ids) == {"INC-OLDHIGH", "INC-OLDCRIT"}
    finally:
        app_main.indexer = orig_idx


def test_merge_refused_on_conflicting_analyst_decisions_with_warning() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    for entry in [
        _wcs_finding("C1", "SSH authentication failure for admin", "high", "2026-12-20T12:10:00Z"),
        _wcs_finding("C2", "SSH authentication failure for root", "high", "2026-12-20T12:10:10Z"),
        _wcs_finding("C3", "SSH successful login following multiple failures", "critical", "2026-12-20T12:10:30Z"),
    ]:
        idx.docs[(entry[0], entry[1])] = entry[2]

    f_fp = _alert("C1", severity="high", score=0.80, ts="2026-12-20T12:10:00Z")
    f_tp = _alert("C3", severity="critical", score=0.95, ts="2026-12-20T12:10:30Z")
    inc_fp = _incident("INC-CONFFP", f_fp, ["C1", "C2"])
    inc_fp.analystDecision = "false_positive"
    inc_fp.analystNote = "Test FP"
    inc_fp.caseStatus = "false_positive"
    inc_tp = _incident("INC-CONFTP", f_tp, ["C3"])
    inc_tp.analystDecision = "true_positive"
    inc_tp.analystNote = "Test TP"
    inc_tp.caseStatus = "acknowledged"
    idx.index_doc(cfg.incidents_index, inc_fp.id, inc_fp.model_dump())
    idx.index_doc(cfg.incidents_index, inc_tp.id, inc_tp.model_dump())
    adapter.sync_grouping_case(inc_fp)
    adapter.sync_grouping_case(inc_tp)

    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline", adapter=adapter)  # type: ignore[arg-type]
    assert res["mergedCount"] == 0
    assert res["mergeConflicts"] == 2

    fp_doc = idx.get_doc(cfg.incidents_index, "INC-CONFFP")["_source"]  # type: ignore[index]
    tp_doc = idx.get_doc(cfg.incidents_index, "INC-CONFTP")["_source"]  # type: ignore[index]
    assert fp_doc["mergedInto"] is None and tp_doc["mergedInto"] is None
    assert fp_doc["mergeConflictWarning"] is True and tp_doc["mergeConflictWarning"] is True
    assert "INC-CONFFP" in fp_doc["mergeConflictReason"] and "INC-CONFTP" in fp_doc["mergeConflictReason"]

    fp_case = adapter.read_finding_case(f_fp.sourceIndex, f_fp.alertId)
    tp_case = adapter.read_finding_case(f_tp.sourceIndex, f_tp.alertId)
    assert fp_case is not None and "merge-conflict" in fp_case["tags"]
    assert tp_case is not None and "merge-conflict" in tp_case["tags"]


def test_merge_close_pending_retry_and_reconcile() -> None:
    cfg = Settings()
    idx = FakeIndexer()
    adapter = WazuhAdapter(idx, cfg)  # type: ignore[arg-type]

    for entry in [
        _wcs_finding("R1", "SSH authentication failure for admin", "high", "2026-12-20T12:20:00Z"),
        _wcs_finding("R2", "SSH authentication failure for root", "high", "2026-12-20T12:20:10Z"),
        _wcs_finding("R3", "SSH successful login following multiple failures", "critical", "2026-12-20T12:20:30Z"),
    ]:
        idx.docs[(entry[0], entry[1])] = entry[2]

    f_high = _alert("R1", severity="high", score=0.80, ts="2026-12-20T12:20:00Z")
    f_crit = _alert("R3", severity="critical", score=0.95, ts="2026-12-20T12:20:30Z")
    inc_high = _incident("INC-RECMAIN", f_high, ["R1", "R2"])
    inc_crit = _incident("INC-RECOLD", f_crit, ["R3"])
    idx.index_doc(cfg.incidents_index, inc_high.id, inc_high.model_dump())
    idx.index_doc(cfg.incidents_index, inc_crit.id, inc_crit.model_dump())

    # Simulate outage during merge close
    idx.fail_case_update = True
    res = run_grouping_to_cases(idx, cfg, grouper_mode="baseline", adapter=adapter)  # type: ignore[arg-type]
    assert res["mergedCount"] == 1
    old_doc = idx.get_doc(cfg.incidents_index, "INC-RECOLD")["_source"]  # type: ignore[index]
    assert old_doc["mergedInto"] == "INC-RECMAIN"
    assert old_doc["caseSyncStatus"] == "pending_retry"

    # Recover and reconcile both surviving and merged incident
    idx.fail_case_update = False
    rec = adapter.reconcile_pending_cases()
    assert rec["checked"] == 2
    assert rec["reconciled"] == 2
    assert rec["stillPending"] == 0

    old_after = idx.get_doc(cfg.incidents_index, "INC-RECOLD")["_source"]  # type: ignore[index]
    assert old_after["caseSyncStatus"] == "synced"
    old_case = adapter.read_finding_case(f_crit.sourceIndex, f_crit.alertId)
    assert old_case is not None
    assert old_case["status"] == "completed"
    assert any("INC-RECMAIN ile birleştirildi" in c["comment"] for c in old_case["comments"])
