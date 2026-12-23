from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.config import Settings
from app.investigator import run_pipeline
from app.models import Incident
from test_integration_hardening import FakeIndexer, _alert, _incident, _wcs_finding


class PipelineIndexer(FakeIndexer):
    """FakeIndexer plus the delete call that run_pipeline sends through the raw HTTP client."""

    def __init__(self) -> None:
        super().__init__()
        self.client = self

    def delete(self, url: str, params: dict | None = None) -> None:
        _, index_name, _, doc_id = url.split("/")
        self.docs.pop((index_name, doc_id), None)


def _run(stale: Incident) -> tuple[PipelineIndexer, Settings]:
    cfg = Settings()
    idx = PipelineIndexer()
    index_name, doc_id, src = _wcs_finding("F1", "SSH authentication failure", "high", "2026-12-20T10:00:00Z")
    idx.docs[(index_name, doc_id)] = src
    idx.index_doc(cfg.incidents_index, stale.id, stale.model_dump())
    run_pipeline(idx, cfg, grouper_mode="baseline")  # type: ignore[arg-type]
    return idx, cfg


def _stale(members: list[str]) -> Incident:
    return _incident("INC-OLD00001", _alert("OLD-ANCHOR"), members)


def test_decided_incident_survives_pipeline_run() -> None:
    old = _stale(["F1", "X1", "X2", "X3"])
    old.analystDecision = "true_positive"
    idx, cfg = _run(old)
    kept = idx.get_doc(cfg.incidents_index, old.id)
    assert kept and kept["_source"]["analystDecision"] == "true_positive"


def test_merged_incident_survives_pipeline_run() -> None:
    old = _stale(["F1"])
    old.mergedInto = "INC-OTHER001"
    idx, cfg = _run(old)
    assert idx.get_doc(cfg.incidents_index, old.id)


def test_incident_with_alerts_outside_this_run_survives() -> None:
    idx, cfg = _run(_stale(["NOT-READ-1", "NOT-READ-2"]))
    assert idx.get_doc(cfg.incidents_index, "INC-OLD00001")


def test_undecided_fully_regrouped_incident_is_still_cleaned_up() -> None:
    old = _stale([])
    idx, cfg = _run(old)
    assert idx.get_doc(cfg.incidents_index, old.id) is None
