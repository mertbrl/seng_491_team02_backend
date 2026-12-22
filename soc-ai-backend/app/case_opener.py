from __future__ import annotations

from collections import Counter
from typing import Any

from .config import Settings
from .grouper import (
    detect_mixed_cluster,
    group_alerts,
    resolve_stable_incident_id,
)
from .indexer_client import WazuhIndexerClient, utc_now_iso
from .models import (
    AgentTraceStep,
    AnalystDecision,
    CanonicalAlert,
    CaseStatus,
    EvidenceItem,
    Incident,
    Severity,
    Verdict,
)
from .normalizer import normalize_wcs_finding
from .wazuh_adapter import WazuhAdapter


def _top_alert_types(alerts: list[CanonicalAlert], limit: int = 3) -> list[str]:
    counts = Counter(a.title for a in alerts if a.title)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [title for title, _ in ranked[:limit]]


def run_grouping_to_cases(
    indexer: WazuhIndexerClient,
    cfg: Settings,
    grouper_mode: str | None = None,
    adapter: WazuhAdapter | None = None,
) -> dict[str, Any]:
    """
    Runs ONLY the "gruplama -> case acma" flow without invoking any agent or LLM:
      1. Reads findings and groups them with AlertBERT (or selected mode).
      2. Resolves stable incident IDs (preserving analyst decision/note/status).
      3. Persists each incident to `soc-ai-incidents` FIRST (single source of truth).
      4. Opens/updates a concise `wazuh.case` on the anchor finding via WazuhAdapter.
      5. On any Indexer case write failure, records `caseSyncStatus="pending_retry"`
         for later completion via `/api/cases/reconcile`.
    """
    wa = adapter or WazuhAdapter(indexer, cfg)
    wa.ensure_indices()
    raw_hits = wa.fetch_findings(size=1000)
    active_mode = (grouper_mode or cfg.grouper_mode).lower()
    if not raw_hits:
        return {
            "rawFindings": 0,
            "grouperMode": active_mode,
            "incidentCount": 0,
            "casesSynced": 0,
            "casesPendingRetry": 0,
            "casesConflictSkipped": 0,
            "incidents": [],
        }

    alerts = [normalize_wcs_finding(h) for h in raw_hits]
    groups = group_alerts(alerts, mode=active_mode, model_dir=cfg.alertbert_model_dir)

    existing_hits = indexer.search(cfg.incidents_index, {"match_all": {}}, size=500)
    existing_incidents = [h["_source"] for h in existing_hits if h.get("_source")]

    incidents: list[Incident] = []
    claimed_ids: set[str] = set()
    synced_count = 0
    pending_count = 0
    conflict_count = 0

    for grp in groups:
        member_ids = [a.alertId for a in grp.alerts]
        stable_id, matched_src = resolve_stable_incident_id(
            member_ids,
            grp.incident_id,
            existing_incidents,
            jaccard_threshold=0.50,
            claimed_ids=claimed_ids,
        )
        grp.incident_id = stable_id
        claimed_ids.add(stable_id)

        mixed_warning, mixed_reason = detect_mixed_cluster(grp.alerts)
        preferred_anchor = (
            str(matched_src.get("anchorFindingId") or "") or None
            if matched_src
            else None
        )
        chosen_anchor, anchor_conflict = wa.select_anchor_finding(
            grp.alerts,
            grp.incident_id,
            preferred_anchor_id=preferred_anchor,
        )
        grp.anchor = chosen_anchor

        hosts = sorted({a.host for a in grp.alerts if a.host})
        top_types = _top_alert_types(grp.alerts, limit=3)
        sources = sorted({a.source for a in grp.alerts})
        mitre_techniques: list[str] = []
        for a in grp.alerts:
            for tech in a.mitreTechniques:
                if tech not in mitre_techniques:
                    mitre_techniques.append(tech)
        target_user = next((a.user for a in grp.alerts if a.user), None)
        severity: Severity = grp.anchor.severity

        hosts_str = ", ".join(hosts or [grp.host])
        types_str = ", ".join(top_types or [grp.anchor.title])
        summary = (
            f"{len(grp.alerts)} alarm | Hostlar: {hosts_str} | "
            f"Zaman: {grp.first_seen} - {grp.last_seen} | "
            f"Severity: {severity} | Turler: {types_str}"
        )

        # Preserve prior analyst state and any prior investigation metadata when re-grouping.
        analyst_decision: AnalystDecision = (
            matched_src.get("analystDecision", "pending")
            if matched_src
            else "pending"
        )
        analyst_note: str | None = (
            matched_src.get("analystNote") if matched_src else None
        )
        case_status: CaseStatus = (
            matched_src.get("caseStatus", "active") if matched_src else "active"
        )
        verdict: Verdict = (
            matched_src.get("verdict", "needs_analyst")
            if matched_src
            else "needs_analyst"
        )
        confidence: float = (
            float(matched_src.get("confidence", 0.0)) if matched_src else 0.0
        )
        agent_trace = (
            [AgentTraceStep.model_validate(s) for s in matched_src.get("agentTrace") or []]
            if matched_src
            else []
        )
        evidence = (
            [EvidenceItem.model_validate(e) for e in matched_src.get("evidence") or []]
            if matched_src
            else []
        )
        title = (
            str(matched_src.get("title") or grp.anchor.title)
            if matched_src
            else grp.anchor.title
        )

        now = utc_now_iso()
        incident = Incident(
            id=grp.incident_id,
            title=title,
            summary=summary,
            severity=severity,
            verdict=verdict,
            confidence=confidence,
            rawAlertCount=len(grp.alerts),
            sources=sources,
            host=grp.host,
            hosts=hosts,
            sourceIp=grp.source_ip,
            topAlertTypes=top_types,
            targetUser=target_user,
            mitreTechniques=mitre_techniques,
            firstSeen=grp.first_seen,
            lastSeen=grp.last_seen,
            groupingMethod=grp.grouping_method,
            caseStatus=case_status,
            anchorFindingId=grp.anchor.alertId,
            anchorFindingIndex=grp.anchor.sourceIndex,
            memberFindingIds=member_ids,
            caseSyncStatus="pending_retry",
            caseSyncError=None,
            mixedClusterWarning=mixed_warning,
            mixedClusterReason=mixed_reason,
            analystDecision=analyst_decision,
            analystNote=analyst_note,
            updatedAt=now,
            agentTrace=agent_trace,
            evidence=evidence,
        )

        # Source of Truth: persist incident in soc-ai-incidents BEFORE touching wazuh.case.
        indexer.index_doc(
            cfg.incidents_index, incident.id, incident.model_dump(), refresh=True
        )

        sync_status, sync_err = wa.sync_grouping_case(
            incident, anchor_conflict=anchor_conflict
        )
        incident.caseSyncStatus = sync_status
        incident.caseSyncError = sync_err
        indexer.index_doc(
            cfg.incidents_index, incident.id, incident.model_dump(), refresh=True
        )

        if sync_status == "synced":
            synced_count += 1
        elif sync_status == "conflict_skipped":
            conflict_count += 1
        else:
            pending_count += 1

        incidents.append(incident)

    return {
        "rawFindings": len(raw_hits),
        "grouperMode": active_mode,
        "incidentCount": len(incidents),
        "casesSynced": synced_count,
        "casesPendingRetry": pending_count,
        "casesConflictSkipped": conflict_count,
        "incidents": [i.model_dump() for i in incidents],
    }
