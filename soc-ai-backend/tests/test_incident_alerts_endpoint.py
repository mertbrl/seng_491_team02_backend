from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import app.main as main
from test_agentic_investigation import FakeAgenticIndexer, _seed_ssh_env


def test_alerts_endpoint_returns_only_members_of_the_incident(monkeypatch) -> None:
    idx = FakeAgenticIndexer()
    inc = _seed_ssh_env(idx, main.settings)
    f_idx = inc.anchorFindingIndex
    # Same host and IP, but the grouper put it into another incident.
    idx.docs[(f_idx, "F-OTHER")] = dict(idx.docs[(f_idx, "F-ANCHOR")])
    monkeypatch.setattr(main, "indexer", idx)

    out = main.get_incident_alerts(inc.id)
    assert [a["alertId"] for a in out["alerts"]] == ["F-ANCHOR"]
    assert out["total"] == 1
