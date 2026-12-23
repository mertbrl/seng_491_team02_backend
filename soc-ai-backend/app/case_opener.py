from __future__ import annotations

from collections import Counter
from typing import Any

from .config import Settings
from .grouper import (
    detect_mixed_cluster,
    find_overlapping_incidents,
    free_incident_id,
    group_alerts,
    only_seen_members,
    stored_anchor,
    with_older_members,
)
from .indexer_client import WazuhIndexerClient, utc_now_iso
from .insights import quick_facts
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

SEV_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _top_alert_types(alerts: list[CanonicalAlert], limit: int = 3) -> list[str]:
    counts = Counter(a.title for a in alerts if a.title)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [title for title, _ in ranked[:limit]]


def _max_severity(
    alerts: list[CanonicalAlert],
    extra_severities: list[str] | None = None,
) -> Severity:
    best_sev = "low"
    best_rank = 0
    for a in alerts:
        r = SEV_RANK.get(a.severity, 0)
        if r > best_rank:
            best_rank = r
            best_sev = a.severity
    for s in extra_severities or []:
        r = SEV_RANK.get(str(s), 0)
        if r > best_rank:
            best_rank = r
            best_sev = str(s)
    return best_sev  # type: ignore[return-value]


def _merge_notes(sources: list[tuple[str, str | None]]) -> str | None:
    parts: list[str] = []
    seen_texts: set[str] = set()
    for inc_id, raw_note in sources:
        note = (raw_note or "").strip()
        if not note or note in seen_texts:
            continue
        seen_texts.add(note)
        parts.append(note if len(sources) == 1 else f"[{inc_id}] {note}")
    if not parts:
        return None
    # If all notes came from a single non-empty source, keep it verbatim without extra prefix.
    if len(parts) == 1 and parts[0].startswith("[") and "] " in parts[0]:
        _, rest = parts[0].split("] ", 1)
        return rest
    return " | ".join(parts)


def run_grouping_to_cases(
    indexer: WazuhIndexerClient,
    cfg: Settings,
    grouper_mode: str | None = None,
    adapter: WazuhAdapter | None = None,
) -> dict[str, Any]:
    """
    Runs ONLY the "gruplama -> case acma" flow without invoking any agent or LLM:
      1. Reads findings and groups them with AlertBERT (or selected mode).
      2. Detects overlapping existing incidents (never deletes old docs):
         - Conflicting analyst decisions (true_positive vs false_positive):
           refuses auto-merge and sets `mergeConflictWarning=True` on both.
         - Compatible merge: absorbs old incidents with `mergedInto=<target_id>`,
           closes their Wazuh case with `"<target_id> ile birleştirildi."`,
           carries analyst decision & note forward, and preserves MAX severity.
      3. Persists each incident to `soc-ai-incidents` FIRST (single source of truth).
      4. Opens/updates a concise `wazuh.case` on the anchor finding via WazuhAdapter.
      5. On any Indexer case write failure, records `caseSyncStatus="pending_retry"`
         for later completion via `/api/cases/reconcile`.
    """
    wa = adapter or WazuhAdapter(indexer, cfg)
    wa.ensure_indices()
    raw_hits = wa.fetch_findings()
    active_mode = (grouper_mode or cfg.grouper_mode).lower()
    if not raw_hits:
        return {
            "rawFindings": 0,
            "grouperMode": active_mode,
            "incidentCount": 0,
            "casesSynced": 0,
            "casesPendingRetry": 0,
            "casesConflictSkipped": 0,
            "mergedCount": 0,
            "mergeConflicts": 0,
            "incidents": [],
        }

    alerts = [normalize_wcs_finding(h) for h in raw_hits]
    groups = group_alerts(alerts, mode=active_mode, model_dir=cfg.alertbert_model_dir)

    existing_hits = indexer.search(cfg.incidents_index, {"match_all": {}}, size=500)
    all_existing = {
        str(h["_source"].get("id")): h["_source"] for h in existing_hits if h.get("_source")
    }
    seen_ids = {a.alertId for a in alerts}
    existing_incidents = only_seen_members(list(all_existing.values()), seen_ids)

    incidents: list[Incident] = []
    claimed_ids: set[str] = set()
    synced_count = 0
    pending_count = 0
    conflict_count = 0
    merged_count = 0
    merge_conflicts = 0

    for grp in groups:
        member_ids = [a.alertId for a in grp.alerts]
        overlapping = find_overlapping_incidents(
            member_ids,
            existing_incidents,
            jaccard_threshold=0.50,
            claimed_ids=claimed_ids,
        )
        absorbed_srcs: list[dict[str, Any]] = []
        matched_src: dict[str, Any] | None = None

        if len(overlapping) >= 2:
            decided = [
                inc
                for inc in overlapping
                if inc.get("analystDecision") in ("true_positive", "false_positive")
            ]
            distinct_decisions = {str(inc["analystDecision"]) for inc in decided}
            if len(distinct_decisions) > 1:
                # Conflicting analyst decisions -> refuse auto-merge and warn analyst!
                reason = (
                    "Farklı analist kararları nedeniyle otomatik birleştirme yapılmadı: "
                    + ", ".join(f"{c['id']} ({c['analystDecision']})" for c in decided)
                )
                now = utc_now_iso()
                for cand in overlapping:
                    cid = str(cand["id"])
                    claimed_ids.add(cid)
                    cand_inc = Incident.model_validate(all_existing[cid])
                    cand_inc.mergedInto = None
                    cand_inc.mergeConflictWarning = True
                    cand_inc.mergeConflictReason = reason
                    cand_inc.updatedAt = now
                    cand_inc.caseSyncStatus = "pending_retry"
                    cand_inc.caseSyncError = None
                    indexer.index_doc(
                        cfg.incidents_index,
                        cand_inc.id,
                        cand_inc.model_dump(),
                        refresh=True,
                    )
                    w_status, w_err = wa.sync_merge_conflict_warning(cand_inc)
                    cand_inc.caseSyncStatus = w_status
                    cand_inc.caseSyncError = w_err
                    indexer.index_doc(
                        cfg.incidents_index,
                        cand_inc.id,
                        cand_inc.model_dump(),
                        refresh=True,
                    )
                    if w_status == "synced":
                        synced_count += 1
                    elif w_status == "conflict_skipped":
                        conflict_count += 1
                    else:
                        pending_count += 1
                    incidents.append(cand_inc)
                    merge_conflicts += 1
                continue

            matched_src = overlapping[0]
            absorbed_srcs = overlapping[1:]
            grp.incident_id = str(matched_src["id"])
            claimed_ids.add(grp.incident_id)
            for ab in absorbed_srcs:
                claimed_ids.add(str(ab["id"]))
        elif len(overlapping) == 1:
            matched_src = overlapping[0]
            grp.incident_id = str(matched_src["id"])
            claimed_ids.add(grp.incident_id)
        else:
            grp.incident_id = free_incident_id(
                grp.incident_id, member_ids[0], set(all_existing) | claimed_ids
            )
            claimed_ids.add(grp.incident_id)

        # From here on work with the full stored documents, not the trimmed copies.
        absorbed_srcs = [all_existing[str(s["id"])] for s in absorbed_srcs]
        first_seen = grp.first_seen
        if matched_src:
            matched_src = all_existing[str(matched_src["id"])]
            member_ids, first_seen = with_older_members(grp, matched_src, seen_ids)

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
        if matched_src and (kept := stored_anchor(chosen_anchor, matched_src, seen_ids)):
            grp.anchor, anchor_conflict = kept, False

        hosts = sorted({a.host for a in grp.alerts if a.host})
        top_types = _top_alert_types(grp.alerts, limit=3)
        sources = sorted({a.source for a in grp.alerts})
        mitre_techniques: list[str] = []
        for a in grp.alerts:
            for tech in a.mitreTechniques:
                if tech not in mitre_techniques:
                    mitre_techniques.append(tech)
        target_user = next((a.user for a in grp.alerts if a.user), None)

        extra_sevs: list[str] = []
        if matched_src:
            extra_sevs.append(str(matched_src.get("severity") or "low"))
        for ab in absorbed_srcs:
            extra_sevs.append(str(ab.get("severity") or "low"))
        severity: Severity = _max_severity(grp.alerts, extra_sevs)

        hosts_str = ", ".join(hosts or [grp.host])
        types_str = ", ".join(top_types or [grp.anchor.title])
        summary = (
            f"{len(member_ids)} alarm | Hostlar: {hosts_str} | "
            f"Zaman: {first_seen} - {grp.last_seen} | "
            f"Severity: {severity} | Turler: {types_str}"
        )

        # Carry forward analyst decision, note, and status from primary or absorbed incidents.
        if absorbed_srcs and matched_src is not None:
            decision_sources = [matched_src] + absorbed_srcs
            chosen_decision: AnalystDecision = next(
                (
                    s["analystDecision"]
                    for s in decision_sources
                    if s.get("analystDecision") in ("true_positive", "false_positive")
                ),
                "pending",
            )
            analyst_decision = chosen_decision
            analyst_note = _merge_notes(
                [(str(s["id"]), s.get("analystNote")) for s in decision_sources]
            )
            if analyst_decision == "true_positive":
                case_status: CaseStatus = "acknowledged"
            elif analyst_decision == "false_positive":
                case_status = "false_positive"
            else:
                case_status = matched_src.get("caseStatus", "active")
            merged_from = sorted(
                set(
                    list(matched_src.get("mergedFrom") or [])
                    + [str(a["id"]) for a in absorbed_srcs]
                )
            )
        else:
            analyst_decision = (
                matched_src.get("analystDecision", "pending")
                if matched_src
                else "pending"
            )
            analyst_note = (
                matched_src.get("analystNote") if matched_src else None
            )
            case_status = (
                matched_src.get("caseStatus", "active") if matched_src else "active"
            )
            merged_from = list(matched_src.get("mergedFrom") or []) if matched_src else []

        prior = Incident.model_validate(matched_src) if matched_src else None
        since_investigation = 0
        if prior and prior.investigationMode in ("llm", "rules"):
            # Regrouping must not erase the analysis text; new members are only flagged.
            summary = prior.summary
            since_investigation = prior.alertsSinceInvestigation + len(
                set(member_ids) - set(prior.memberFindingIds)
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
            rawAlertCount=len(member_ids),
            sources=sources,
            host=grp.host,
            hosts=hosts,
            sourceIp=grp.source_ip,
            topAlertTypes=top_types,
            quickFacts=quick_facts(grp.alerts),
            targetUser=target_user,
            mitreTechniques=mitre_techniques,
            firstSeen=first_seen,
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
            mergedInto=None,
            mergedFrom=merged_from,
            mergeConflictWarning=False,
            mergeConflictReason=None,
            analystDecision=analyst_decision,
            analystNote=analyst_note,
            updatedAt=now,
            agentTrace=agent_trace,
            evidence=evidence,
            investigationMode=prior.investigationMode if prior else "none",
            investigatedAt=prior.investigatedAt if prior else None,
            alertsSinceInvestigation=since_investigation,
            attackIndicators=prior.attackIndicators if prior else [],
            benignIndicators=prior.benignIndicators if prior else [],
            missingEvidence=prior.missingEvidence if prior else [],
            nextSteps=prior.nextSteps if prior else [],
            baseline=prior.baseline if prior else None,
            explanation=prior.explanation if prior else None,
            explanationFor=prior.explanationFor if prior else None,
        )

        # Source of Truth: persist surviving incident in soc-ai-incidents BEFORE touching wazuh.case.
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

        # Archive absorbed old incidents (NEVER delete!) and close their Wazuh cases.
        for old_src in absorbed_srcs:
            old_inc = Incident.model_validate(old_src)
            old_inc.mergedInto = incident.id
            old_inc.caseStatus = "completed"
            old_inc.mergeConflictWarning = False
            old_inc.mergeConflictReason = None
            old_inc.updatedAt = now
            old_inc.caseSyncStatus = "pending_retry"
            old_inc.caseSyncError = None
            indexer.index_doc(
                cfg.incidents_index, old_inc.id, old_inc.model_dump(), refresh=True
            )
            m_status, m_err = wa.close_merged_case(
                old_inc, target_incident_id=incident.id
            )
            old_inc.caseSyncStatus = m_status
            old_inc.caseSyncError = m_err
            indexer.index_doc(
                cfg.incidents_index, old_inc.id, old_inc.model_dump(), refresh=True
            )
            merged_count += 1

        incidents.append(incident)

    return {
        "rawFindings": len(raw_hits),
        "grouperMode": active_mode,
        "incidentCount": len(incidents),
        "casesSynced": synced_count,
        "casesPendingRetry": pending_count,
        "casesConflictSkipped": conflict_count,
        "mergedCount": merged_count,
        "mergeConflicts": merge_conflicts,
        "incidents": [i.model_dump() for i in incidents],
    }
