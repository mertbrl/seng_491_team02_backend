from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.config import Settings
from app.grouper import AlertGroup
from app.investigator import investigate_group
from app.models import CanonicalAlert, Incident
from test_integration_hardening import FakeIndexer, _alert

EVENTS = ".ds-wazuh-events-v5-access-management-000001"


class EventIndexer(FakeIndexer):
    """Lets `source.ip` / `wazuh.agent.name` term queries match nested fields."""

    def search(self, index_pattern, query, size=500, sort=None):  # type: ignore[no-untyped-def]
        hits = super().search(index_pattern, {"match_all": {}}, size=10_000)
        for field, expected in (query.get("term") or {}).items():
            def value(src, path=field.split(".")):  # type: ignore[no-untyped-def]
                for part in path:
                    src = (src or {}).get(part)
                return src
            hits = [h for h in hits if value(h["_source"]) == expected]
        return hits[:size]


def _login(ts: str, host: str) -> dict:
    return {
        "@timestamp": ts,
        "source": {"ip": "198.51.100.10"},
        "event": {"action": "ssh_login", "outcome": "success", "original": "Accepted password"},
        "wazuh": {"agent": {"name": host}},
    }


def _failures(n: int, severity: str = "low") -> list[CanonicalAlert]:
    out = []
    for i in range(n):
        a = _alert(f"F{i}", severity=severity, score=0.3, ts=f"2026-12-20T10:00:{i:02d}Z")
        a.outcome = "failure"
        out.append(a)
    return out


def _investigate(alerts: list[CanonicalAlert], events: list[dict]) -> Incident:
    idx = EventIndexer()
    for i, src in enumerate(events):
        idx.docs[(EVENTS, f"E{i}")] = src
    group = AlertGroup(
        incident_id="INC-TEST0001", alerts=alerts, anchor=alerts[0], host="web-01", source_ip="198.51.100.10",
        first_seen=alerts[0].timestamp, last_seen=alerts[-1].timestamp, grouping_method="test",
    )
    return investigate_group(group, idx, Settings())  # type: ignore[arg-type]


def test_old_login_on_another_host_does_not_make_one_failure_critical() -> None:
    inc = _investigate(_failures(1), [_login("2026-11-30T10:00:00Z", "jump-01")])
    assert inc.verdict == "needs_analyst"
    assert inc.severity == "low"


def test_old_login_on_the_same_host_does_not_count_as_a_successful_brute_force() -> None:
    inc = _investigate(_failures(10), [_login("2026-11-30T10:00:00Z", "web-01")])
    assert inc.verdict == "needs_analyst"


def test_one_typo_before_a_login_is_not_a_brute_force() -> None:
    inc = _investigate(_failures(1), [_login("2026-12-20T10:00:30Z", "web-01")])
    assert inc.verdict == "needs_analyst"


def test_real_brute_force_with_login_afterwards_is_still_critical() -> None:
    inc = _investigate(_failures(10), [_login("2026-12-20T10:00:30Z", "web-01")])
    assert inc.verdict == "likely_true_positive"
    assert inc.severity == "critical"


def test_unknown_scan_is_not_titled_as_a_scheduled_backup() -> None:
    scan = [_alert("S1", title="ET SCAN Nmap port scan detected")]
    inc = _investigate(scan, [])
    assert "Yedekleme" not in inc.title
    assert inc.verdict != "likely_false_positive"
