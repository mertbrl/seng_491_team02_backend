from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.grouper import detect_mixed_cluster, group_alerts, resolve_stable_incident_id
from app.models import CanonicalAlert, EvidenceItem, Incident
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
                if not idx.startswith(index_pattern[:-1]):
                    continue
            elif idx != index_pattern:
                continue
            if "term" in query:
                field, expected = next(iter(query["term"].items()))
                if src.get(field) != expected:
                    continue
            results.append({"_index": idx, "_id": did, "_source": copy.deepcopy(src)})
        return results[:size]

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
