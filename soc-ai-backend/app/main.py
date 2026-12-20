from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException

from .config import settings
from .indexer_client import WazuhIndexerClient, utc_now_iso
from .investigator import compute_summary, run_pipeline
from .models import FeedbackRequest, Incident
from .seeder import seed_demo_scenarios

indexer = WazuhIndexerClient(settings)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        indexer.ensure_soc_indices()
    except Exception:
        # Indexer may still be warming up; endpoints will retry lazily.
        pass
    yield
    indexer.close()


app = FastAPI(
    title="SOC Agentic Investigation Backend",
    version="5.0.0",
    lifespan=lifespan,
)


def _load_incidents() -> list[Incident]:
    hits = indexer.search(
        settings.incidents_index,
        {"match_all": {}},
        size=200,
        sort=[{"updatedAt": "desc"}],
    )
    items: list[Incident] = []
    for h in hits:
        try:
            items.append(Incident.model_validate(h["_source"]))
        except Exception:
            continue
    items.sort(
        key=lambda i: (
            {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(i.severity, 0),
            i.rawAlertCount,
        ),
        reverse=True,
    )
    return items


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        ch = indexer.cluster_health()
        findings_count = indexer.count(settings.findings_pattern)
        events_count = indexer.count(settings.events_pattern)
        incidents_count = indexer.count(settings.incidents_index)
        return {
            "status": "ok",
            "indexerStatus": ch.get("status"),
            "indexerCluster": ch.get("cluster_name"),
            "findingsCount": findings_count,
            "eventsCount": events_count,
            "incidentsCount": incidents_count,
            "ollamaConfigured": bool(settings.ollama_base_url),
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Indexer error: {exc}") from exc


@app.get("/api/incidents")
def list_incidents() -> dict[str, Any]:
    indexer.ensure_soc_indices()
    incidents = _load_incidents()
    if not incidents:
        findings_count = indexer.count(settings.findings_pattern)
        if findings_count > 0:
            run_pipeline(indexer, settings)
            incidents = _load_incidents()
    return {
        "summary": compute_summary(incidents).model_dump(),
        "incidents": [i.model_dump() for i in incidents],
    }


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    hit = indexer.get_doc(settings.incidents_index, incident_id)
    if not hit:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    return {"incident": hit["_source"]}


@app.post("/api/incidents/{incident_id}/feedback")
def submit_feedback(incident_id: str, payload: FeedbackRequest) -> dict[str, Any]:
    hit = indexer.get_doc(settings.incidents_index, incident_id)
    if not hit:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")

    inc = Incident.model_validate(hit["_source"])
    inc.analystDecision = payload.decision
    if payload.decision == "true_positive":
        inc.caseStatus = "acknowledged"
        wazuh_status = "acknowledged"
        comment_text = "Analist karari: True Positive onaylandi."
    elif payload.decision == "false_positive":
        inc.caseStatus = "false_positive"
        # Wazuh 5.0 native Case status enum uses completed/audit/error instead of false_positive.
        wazuh_status = "completed"
        comment_text = "Analist karari: False Positive olarak isaretlendi."
    else:
        inc.caseStatus = "active"
        wazuh_status = "active"
        comment_text = "Analist karari sifirlandi (yeniden inceleniyor)."

    if payload.note:
        inc.analystNote = payload.note
        comment_text = f"{comment_text} Not: {payload.note}"
    inc.updatedAt = utc_now_iso()

    indexer.index_doc(
        settings.incidents_index, inc.id, inc.model_dump(), refresh=True
    )

    # Sync status + comment onto the live Wazuh 5.0 anchor finding case.
    try:
        indexer.append_case_comment(
            inc.anchorFindingIndex,
            inc.anchorFindingId,
            status=wazuh_status,
            author="analyst",
            comment=comment_text,
        )
    except FileNotFoundError:
        pass

    incidents = _load_incidents()
    return {
        "incident": inc.model_dump(),
        "summary": compute_summary(incidents).model_dump(),
    }


@app.post("/api/pipeline/run")
def trigger_pipeline() -> dict[str, Any]:
    return run_pipeline(indexer, settings)


@app.post("/api/demo/seed")
def seed_and_run() -> dict[str, Any]:
    seed_stats = seed_demo_scenarios(indexer)
    pipeline_result = run_pipeline(indexer, settings)
    return {
        "seed": seed_stats,
        "pipeline": pipeline_result,
    }
