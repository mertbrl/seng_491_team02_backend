from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException

from .agent_investigator import investigate_incident_agentic
from .case_opener import run_grouping_to_cases
from .chat_service import answer_incident_chat
from .config import settings
from .grouper import get_alertbert_grouper
from .indexer_client import WazuhIndexerClient, utc_now_iso
from .investigator import compute_summary, run_pipeline
from .models import ChatRequest, FeedbackRequest, Incident
from .normalizer import normalize_wcs_finding
from .seeder import seed_demo_scenarios
from .wazuh_adapter import WazuhAdapter

indexer = WazuhIndexerClient(settings)
wazuh_adapter = WazuhAdapter(indexer, settings)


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


def _load_incidents(include_merged: bool = False) -> list[Incident]:
    hits = indexer.search(
        settings.incidents_index,
        {"match_all": {}},
        size=200,
        sort=[{"updatedAt": "desc"}],
    )
    items: list[Incident] = []
    for h in hits:
        try:
            inc = Incident.model_validate(h["_source"])
            if not include_merged and inc.mergedInto:
                continue
            items.append(inc)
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
        ab = get_alertbert_grouper(settings.alertbert_model_dir)
        eval_summary = None
        if ab.eval_report:
            stress = ab.eval_report.get("benchmark_b_simultaneous_high_noise", {})
            eval_summary = {
                "vocabSize": ab.eval_report.get("vocab_size"),
                "stressTestAlertBert": stress.get("alertbert"),
                "stressTestTimeDelta": stress.get("time_delta_baseline"),
            }
        return {
            "status": "ok",
            "indexerStatus": ch.get("status"),
            "indexerCluster": ch.get("cluster_name"),
            "findingsCount": findings_count,
            "eventsCount": events_count,
            "incidentsCount": incidents_count,
            "ollamaConfigured": bool(settings.ollama_base_url),
            "llmConfigured": bool(settings.llm_base_url),
            "llmModel": settings.llm_model if settings.llm_base_url else None,
            "grouperMode": settings.grouper_mode if ab.loaded else "baseline",
            "alertbertLoaded": ab.loaded,
            "alertbertVocabSize": len(ab.vocab) if ab.vocab else 0,
            "alertbertEvalSummary": eval_summary,
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Indexer error: {exc}") from exc


@app.get("/api/model/alertbert")
def get_alertbert_report() -> dict[str, Any]:
    ab = get_alertbert_grouper(settings.alertbert_model_dir)
    if not ab.loaded or not ab.eval_report:
        raise HTTPException(status_code=404, detail="AlertBERT model/report not found")
    return ab.eval_report


@app.get("/api/incidents")
def list_incidents(include_merged: bool = False) -> dict[str, Any]:
    indexer.ensure_soc_indices()
    incidents = _load_incidents(include_merged=include_merged)
    if not incidents and indexer.count(settings.incidents_index) == 0:
        findings_count = indexer.count(settings.findings_pattern)
        if findings_count > 0:
            run_pipeline(indexer, settings)
            incidents = _load_incidents(include_merged=include_merged)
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


@app.get("/api/incidents/{incident_id}/alerts")
def get_incident_alerts(incident_id: str) -> dict[str, Any]:
    hit = indexer.get_doc(settings.incidents_index, incident_id)
    if not hit:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    inc = Incident.model_validate(hit["_source"])
    raw_hits = indexer.search(
        settings.findings_pattern,
        {
            "bool": {
                "must": [
                    {"term": {"wazuh.agent.name": inc.host}},
                    {"term": {"source.ip": inc.sourceIp}},
                ]
            }
        },
        size=200,
        sort=[{"@timestamp": "desc"}],
    )
    alerts = [normalize_wcs_finding(h).model_dump() for h in raw_hits]
    return {
        "incidentId": incident_id,
        "total": len(alerts),
        "alerts": alerts,
    }


@app.post("/api/incidents/{incident_id}/investigate")
def investigate_incident(incident_id: str) -> dict[str, Any]:
    try:
        return investigate_incident_agentic(
            incident_id=incident_id,
            indexer=indexer,
            cfg=settings,
            adapter=wazuh_adapter,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}") from exc


@app.post("/api/incidents/{incident_id}/chat")
def chat_with_incident(incident_id: str, payload: ChatRequest) -> dict[str, Any]:
    hit = indexer.get_doc(settings.incidents_index, incident_id)
    if not hit:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    inc = Incident.model_validate(hit["_source"])
    resp = answer_incident_chat(settings, inc, payload.message, payload.history)
    return resp.model_dump()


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

    # Source of Truth: persist analyst verdict in soc-ai-incidents FIRST.
    inc.updatedAt = utc_now_iso()
    indexer.index_doc(
        settings.incidents_index, inc.id, inc.model_dump(), refresh=True
    )

    # Reflect verdict onto Wazuh Case via isolated adapter (never loses verdict on error).
    sync_status, sync_err = wazuh_adapter.sync_analyst_feedback(
        inc,
        wazuh_status=wazuh_status,
        comment_text=comment_text,
        author="analyst",
    )
    inc.caseSyncStatus = sync_status
    inc.caseSyncError = sync_err
    indexer.index_doc(
        settings.incidents_index, inc.id, inc.model_dump(), refresh=True
    )

    incidents = _load_incidents()
    return {
        "incident": inc.model_dump(),
        "summary": compute_summary(incidents).model_dump(),
    }


@app.post("/api/grouping/run")
def trigger_grouping_to_cases(mode: str | None = None) -> dict[str, Any]:
    return run_grouping_to_cases(
        indexer, settings, grouper_mode=mode, adapter=wazuh_adapter
    )


@app.post("/api/cases/reconcile")
def reconcile_cases() -> dict[str, Any]:
    return wazuh_adapter.reconcile_pending_cases()


@app.post("/api/pipeline/run")
def trigger_pipeline(mode: str | None = None) -> dict[str, Any]:
    return run_pipeline(indexer, settings, grouper_mode=mode)


@app.post("/api/demo/seed")
def seed_and_run() -> dict[str, Any]:
    seed_stats = seed_demo_scenarios(indexer)
    pipeline_result = run_pipeline(indexer, settings)
    return {
        "seed": seed_stats,
        "pipeline": pipeline_result,
    }
