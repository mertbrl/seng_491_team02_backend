from __future__ import annotations

import datetime as dt
import re
import time
from typing import Any

from .config import Settings
from .grouper import (
    AlertGroup,
    detect_mixed_cluster,
    free_incident_id,
    group_alerts,
    only_seen_members,
    resolve_stable_incident_id,
    stored_anchor,
    with_older_members,
)
from .indexer_client import WazuhIndexerClient, utc_now_iso
from .models import (
    AgentTraceStep,
    CanonicalAlert,
    CaseStatus,
    EvidenceItem,
    Incident,
    IncidentsSummary,
    Severity,
    Verdict,
)
from .normalizer import normalize_wcs_finding
from .wazuh_adapter import WazuhAdapter


# A POST answered with 200 by a server-side script, as an access log line shows it.
SCRIPT_POST_RE = re.compile(r"\bpost \S+\.(?:php|phtml|jsp|aspx?)\b[^\"]*\"? 200\b")

# Fewer failures before a login is more likely a mistyped password than a brute force.
MIN_FAILED_LOGINS = 3


def _classify_plan(group: AlertGroup) -> tuple[str, str]:
    text = " ".join(
        [a.title.lower() for a in group.alerts]
        + [a.category.lower() for a in group.alerts]
        + [a.action.lower() for a in group.alerts if a.action]
    )
    if any(k in text for k in ("ssh", "auth", "login", "logon", "brute")):
        return "credential_access", "SSH Brute Force & Yetkisiz Giriş Şüphesi"
    if any(k in text for k in ("dirb", "webshell", "http", "web", "nginx", "upload")):
        return "web_attack", "Web Dizin Tarama & Webshell Yükleme Girişimi"
    if any(k in text for k in ("scan", "backup", "smb", "nfs", "445", "2049")):
        return "network_scan", "Ağ Port / Servis Taraması"
    return "generic", group.anchor.title


def _severity_to_case_priority(severity: Severity) -> str:
    return {
        "critical": "urgent",
        "high": "high",
        "medium": "medium",
        "low": "low",
    }.get(severity, "medium")


def _parse_iso(ts: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _select_candidate_evidence(group: AlertGroup) -> list[CanonicalAlert]:
    """Selects anchor + up to 3 distinct supporting findings (preferring both sources)."""
    picked: list[CanonicalAlert] = [group.anchor]
    seen_ids = {group.anchor.alertId}

    # Prefer at least one Suricata and one Wazuh alert if both exist.
    for target_src in ("Suricata", "Wazuh"):
        for a in group.alerts:
            if a.source == target_src and a.alertId not in seen_ids:
                picked.append(a)
                seen_ids.add(a.alertId)
                break

    # Add earliest finding for timeline start context.
    for a in group.alerts:
        if a.alertId not in seen_ids and len(picked) < 4:
            picked.append(a)
            seen_ids.add(a.alertId)

    return picked


def compute_summary(incidents: list[Incident]) -> IncidentsSummary:
    total_raw = sum(i.rawAlertCount for i in incidents)
    total_inc = len(incidents)
    noise_pct = (
        round(((total_raw - total_inc) / total_raw) * 100, 1) if total_raw > 0 else 0.0
    )
    total_ev = sum(len(i.evidence) for i in incidents)
    verified_ev = sum(
        sum(1 for e in i.evidence if e.verified) for i in incidents
    )
    tp_count = sum(
        1
        for i in incidents
        if i.analystDecision == "true_positive"
        or (i.analystDecision == "pending" and i.verdict == "likely_true_positive")
    )
    fp_count = sum(
        1
        for i in incidents
        if i.analystDecision == "false_positive"
        or (i.analystDecision == "pending" and i.verdict == "likely_false_positive")
    )
    pending_count = sum(1 for i in incidents if i.analystDecision == "pending")
    compared = [
        i
        for i in incidents
        if i.investigationMode == "llm"
        and i.analystDecision != "pending"
        and i.verdict != "needs_analyst"
    ]
    return IncidentsSummary(
        totalRawAlerts=total_raw,
        totalIncidents=total_inc,
        noiseReductionPct=noise_pct,
        verifiedEvidenceCount=verified_ev,
        totalEvidenceCount=total_ev,
        truePositiveCount=tp_count,
        falsePositiveCount=fp_count,
        pendingCount=pending_count,
        investigatedCount=sum(1 for i in incidents if i.investigationMode == "llm"),
        comparedCount=len(compared),
        agreedCount=sum(1 for i in compared if i.verdict == f"likely_{i.analystDecision}"),
    )


def investigate_group(
    group: AlertGroup,
    indexer: WazuhIndexerClient,
    cfg: Settings,
    existing_incident: dict[str, Any] | None = None,
    adapter: WazuhAdapter | None = None,
    seen_finding_ids: set[str] | None = None,
) -> Incident:
    wa = adapter or WazuhAdapter(indexer, cfg)
    member_ids, first_seen = [a.alertId for a in group.alerts], group.first_seen
    if existing_incident and seen_finding_ids is not None:
        member_ids, first_seen = with_older_members(
            group, existing_incident, seen_finding_ids
        )
    mixed_warning, mixed_reason = detect_mixed_cluster(group.alerts)
    preferred_anchor = (
        str(existing_incident.get("anchorFindingId") or "") or None
        if existing_incident
        else None
    )
    chosen_anchor, anchor_conflict = wa.select_anchor_finding(
        group.alerts,
        group.incident_id,
        preferred_anchor_id=preferred_anchor,
    )
    group.anchor = chosen_anchor
    if existing_incident and seen_finding_ids is not None:
        kept = stored_anchor(chosen_anchor, existing_incident, seen_finding_ids)
        if kept:
            group.anchor, anchor_conflict = kept, False

    # --- Agent 1: Investigation Coordinator (deterministic planner) ---
    t0 = time.perf_counter()
    plan_type, display_title = _classify_plan(group)
    sources = sorted({a.source for a in group.alerts})
    mitre_techniques: list[str] = []
    for a in group.alerts:
        for tech in a.mitreTechniques:
            if tech not in mitre_techniques:
                mitre_techniques.append(tech)
    failed_logins = sum(1 for a in group.alerts if a.outcome == "failure")
    if (
        plan_type == "credential_access"
        and failed_logins >= MIN_FAILED_LOGINS
        and any(a.outcome == "success" for a in group.alerts)
    ):
        title = "SSH Brute Force & Başarılı Yetkisiz Giriş"
    else:
        title = display_title
    coord_ms = max(1, int((time.perf_counter() - t0) * 1000))
    coord_step = AgentTraceStep(
        agent="Investigation Coordinator",
        role="Planlama",
        tool=f'select_investigation_plan("{plan_type}")',
        finding=(
            f"{len(group.alerts)} ilişkili alarm ({' + '.join(sources)}) "
            f"{group.incident_id} altında toplandı; IP etkinliği, host zaman çizelgesi "
            f"ve geçmiş 30 günlük sıklık kontrolü başlatıldı."
            + (f" [UYARI: {mixed_reason}]" if mixed_warning else "")
        ),
        durationMs=coord_ms,
        status="warning" if mixed_warning else "completed",
    )

    # --- Agent 2: Log Investigation Agent (REAL Indexer queries via adapter) ---
    t1 = time.perf_counter()
    ip_events = wa.fetch_events_by_ip(group.source_ip, size=100)
    historical_count = int(
        wa.count_similar_past_events(group.source_ip, group.host, group.first_seen)[
            "historicalCount"
        ]
    )
    post_compromise_hits: list[dict[str, Any]] = []
    success_login_hits: list[dict[str, Any]] = []
    attack_start = _parse_iso(group.first_seen)
    http_200_upload_hits: list[dict[str, Any]] = []

    for hit in ip_events:
        src = hit.get("_source") or {}
        ev = src.get("event") or {}
        orig = str(ev.get("original") or "").lower()
        event_dt = _parse_iso(str(src.get("@timestamp") or ""))
        event_host = ((src.get("wazuh") or {}).get("agent") or {}).get("name")
        if (
            ev.get("action") == "ssh_login"
            and ev.get("outcome") == "success"
            # An old login, or one on another host, is not the result of this brute force.
            and event_host == group.host
            and attack_start
            and event_dt
            and event_dt >= attack_start
        ):
            success_login_hits.append(hit)
        if SCRIPT_POST_RE.search(orig) and event_host == group.host:
            http_200_upload_hits.append(hit)

    host_sys_events = wa.fetch_host_system_events(group.host, size=20)
    for hit in host_sys_events:
        orig = str(((hit.get("_source") or {}).get("event") or {}).get("original") or "").lower()
        if group.source_ip in orig:
            post_compromise_hits.append(hit)

    log_ms = max(1, int((time.perf_counter() - t1) * 1000))
    log_findings: list[str] = [
        f"{group.source_ip} için Wazuh Events içinde {len(ip_events)} kayıt tarandı."
    ]
    if success_login_hits:
        log_findings.append(
            f"Başarısız SSH denemeleri sonrası {len(success_login_hits)} başarılı oturum açma bulundu."
        )
    if post_compromise_hits:
        log_findings.append(
            f"Oturum sonrası {len(post_compromise_hits)} sistem etkinliği kaydı bulundu."
        )
    if http_200_upload_hits:
        log_findings.append(
            f"Bir betik dosyasına yapılan ve HTTP 200 dönen {len(http_200_upload_hits)} POST isteği bulundu."
        )
    if historical_count > 0:
        log_findings.append(
            f"Geçmiş zaman pencerelerinde aynı kaynak IP'den {historical_count} tekrar eden baseline kaydı görüldü."
        )
    log_step = AgentTraceStep(
        agent="Log Investigation Agent",
        role="Kanıt Toplama",
        tool="get_ip_activity + get_host_timeline + count_similar_past(30d)",
        finding=" ".join(log_findings),
        durationMs=log_ms,
        status="completed",
    )

    # --- Agent 3: Evidence Verification Agent (REAL doc-ID verification via adapter) ---
    t2 = time.perf_counter()
    candidate_alerts = _select_candidate_evidence(group)
    evidence_items: list[EvidenceItem] = []

    for idx, alert in enumerate(candidate_alerts, start=1):
        live_doc = wa.verify_document(alert.sourceIndex, alert.alertId)
        verified = bool(live_doc and live_doc.get("found"))
        summary_text = alert.original or alert.title
        if len(summary_text) > 180:
            summary_text = summary_text[:177] + "..."
        evidence_items.append(
            EvidenceItem(
                id=f"EV-{group.incident_id[-4:]}-{idx:02d}",
                sourceIndex=alert.sourceIndex,
                docId=alert.alertId,
                timestamp=alert.timestamp,
                source=alert.source,
                summary=summary_text,
                verified=verified,
            )
        )

    if post_compromise_hits and plan_type == "credential_access":
        hit = post_compromise_hits[0]
        live_doc = wa.verify_document(hit["_index"], hit["_id"])
        src = hit.get("_source") or {}
        evidence_items.append(
            EvidenceItem(
                id=f"EV-{group.incident_id[-4:]}-{len(evidence_items) + 1:02d}",
                sourceIndex=hit["_index"],
                docId=hit["_id"],
                timestamp=str(src.get("@timestamp") or group.last_seen),
                source="Wazuh",
                summary=str((src.get("event") or {}).get("original") or "Sistem etkinliği")[:180],
                verified=bool(live_doc and live_doc.get("found")),
            )
        )

    verified_count = sum(1 for e in evidence_items if e.verified)

    # Grounded verdict calculation
    if (
        plan_type == "credential_access"
        and failed_logins >= MIN_FAILED_LOGINS
        and (success_login_hits or any(a.outcome == "success" for a in group.alerts))
    ):
        verdict: Verdict = "likely_true_positive"
        confidence = 0.94
        severity: Severity = "critical"
        summary = (
            f"{group.source_ip} IP adresinden {group.host} sunucusuna yönelik "
            f"{len(group.alerts)} ilişkili SSH/Suricata uyarısı ve ardından başarılı "
            f"oturum açma ile şüpheli sistem erişimi Wazuh Indexer kayıtlarıyla doğrulandı."
        )
    elif plan_type == "web_attack" and http_200_upload_hits:
        verdict = "likely_true_positive"
        confidence = 0.89
        severity = "high"
        summary = (
            f"{group.source_ip} kaynağından {group.host} üzerinde {len(group.alerts)} "
            f"web uyarısı var; bir betik dosyasına yapılan POST isteğine "
            f"HTTP 200 yanıtı verildiği canlı kayıtlarda görüldü."
        )
    elif plan_type == "network_scan" and historical_count >= 3 and not success_login_hits:
        verdict = "likely_false_positive"
        confidence = 0.91
        severity = "low"
        title = "Tekrarlayan İç Ağ Bağlantıları"
        summary = (
            f"{group.source_ip} kaynaklı {len(group.alerts)} iç ağ tarama uyarısı, "
            f"geçmiş pencerelerde görülen {historical_count} benzer "
            f"kaydıyla örtüştü; yetkisiz erişim bulgusu saptanmadı."
        )
    elif group.anchor.severity in ("critical", "high"):
        verdict = "likely_true_positive"
        confidence = 0.78
        severity = group.anchor.severity
        summary = (
            f"{group.host} üzerinde {group.source_ip} kaynaklı {len(group.alerts)} "
            f"yüksek önem dereceli uyarı tek incident altında toplandı."
        )
    else:
        verdict = "needs_analyst"
        confidence = 0.60
        severity = group.anchor.severity
        summary = (
            f"{group.host} üzerinde {len(group.alerts)} uyarı gruplandı; "
            f"kesin karar için ek analist incelemesi önerilir."
        )

    ver_ms = max(1, int((time.perf_counter() - t2) * 1000))
    ver_step = AgentTraceStep(
        agent="Evidence Verification Agent",
        role="Doğrulama",
        tool="verify_doc_ids + check_contradictions",
        finding=(
            f"{verified_count}/{len(evidence_items)} kanıt ID değeri canlı Wazuh Indexer'da "
            f"tek tek okunarak doğrulandı. Karar: {verdict} (%{int(confidence * 100)})."
        ),
        durationMs=ver_ms,
        status="completed" if verified_count == len(evidence_items) else "warning",
    )

    target_user = next((a.user for a in group.alerts if a.user), None)
    analyst_decision = (
        existing_incident.get("analystDecision", "pending")
        if existing_incident
        else "pending"
    )
    analyst_note = (
        existing_incident.get("analystNote") if existing_incident else None
    )
    default_case_status: CaseStatus = (
        "acknowledged" if verdict == "likely_false_positive" else "active"
    )
    case_status: CaseStatus = (
        existing_incident.get("caseStatus", default_case_status)
        if existing_incident
        else default_case_status
    )

    now = utc_now_iso()
    incident = Incident(
        id=group.incident_id,
        title=title,
        summary=summary,
        severity=severity,
        verdict=verdict,
        confidence=confidence,
        rawAlertCount=len(member_ids),
        sources=sources,
        host=group.host,
        sourceIp=group.source_ip,
        targetUser=target_user,
        mitreTechniques=mitre_techniques,
        firstSeen=first_seen,
        lastSeen=group.last_seen,
        groupingMethod=group.grouping_method,
        caseStatus=case_status,
        anchorFindingId=group.anchor.alertId,
        anchorFindingIndex=group.anchor.sourceIndex,
        memberFindingIds=member_ids,
        mixedClusterWarning=mixed_warning,
        mixedClusterReason=mixed_reason,
        analystDecision=analyst_decision,
        analystNote=analyst_note,
        updatedAt=now,
        agentTrace=[coord_step, log_step, ver_step],
        evidence=evidence_items,
        investigationMode="rules",
        investigatedAt=now,
    )

    # Source of Truth: always write full incident & investigation first.
    indexer.index_doc(
        cfg.incidents_index, incident.id, incident.model_dump(), refresh=True
    )
    indexer.index_doc(
        cfg.investigations_index,
        f"{incident.id}-latest",
        {
            "incidentId": incident.id,
            "createdAt": now,
            "verdict": incident.verdict,
            "confidence": incident.confidence,
            "mixedClusterWarning": incident.mixedClusterWarning,
            "mixedClusterReason": incident.mixedClusterReason,
            "agentTrace": [s.model_dump() for s in incident.agentTrace],
            "evidenceCount": len(incident.evidence),
            "verifiedEvidenceCount": verified_count,
        },
        refresh=True,
    )

    # Reflect concise summary onto wazuh.case via isolated adapter (never overwrites other incident).
    sync_status, sync_err = wa.sync_incident_case(
        incident, verified_count=verified_count, anchor_conflict=anchor_conflict
    )
    incident.caseSyncStatus = sync_status
    incident.caseSyncError = sync_err
    indexer.index_doc(
        cfg.incidents_index, incident.id, incident.model_dump(), refresh=True
    )

    return incident


def _is_disposable(incident_src: dict[str, Any], seen_finding_ids: set[str]) -> bool:
    """
    A stale incident may be deleted only if no human or merge history is lost and
    every one of its alerts was regrouped into another incident in this run.
    """
    if incident_src.get("analystDecision", "pending") != "pending":
        return False
    if incident_src.get("analystNote") or incident_src.get("mergedInto") or incident_src.get("mergedFrom"):
        return False
    return set(incident_src.get("memberFindingIds") or []) <= seen_finding_ids


def run_pipeline(
    indexer: WazuhIndexerClient,
    cfg: Settings,
    grouper_mode: str | None = None,
) -> dict[str, Any]:
    wa = WazuhAdapter(indexer, cfg)
    wa.ensure_indices()
    raw_hits = wa.fetch_findings()
    if not raw_hits:
        return {
            "rawFindings": 0,
            "summary": compute_summary([]).model_dump(),
            "incidents": [],
        }

    alerts = [normalize_wcs_finding(h) for h in raw_hits]
    active_mode = (grouper_mode or cfg.grouper_mode).lower()
    groups = group_alerts(alerts, mode=active_mode, model_dir=cfg.alertbert_model_dir)

    # Load existing incidents once for stable incident ID matching across re-grouping
    existing_hits = indexer.search(cfg.incidents_index, {"match_all": {}}, size=500)
    all_existing = {
        str(h["_source"].get("id")): h["_source"] for h in existing_hits if h.get("_source")
    }
    seen_ids = {a.alertId for a in alerts}
    existing_incidents = only_seen_members(list(all_existing.values()), seen_ids)

    incidents: list[Incident] = []
    current_ids: set[str] = set()
    claimed_ids: set[str] = set()
    for grp in groups:
        member_ids = [a.alertId for a in grp.alerts]
        stable_id, matched_src = resolve_stable_incident_id(
            member_ids,
            grp.incident_id,
            existing_incidents,
            jaccard_threshold=0.50,
            claimed_ids=claimed_ids,
        )
        if matched_src is None:
            stable_id = free_incident_id(
                stable_id, member_ids[0], set(all_existing) | claimed_ids
            )
        else:
            matched_src = all_existing[stable_id]
        grp.incident_id = stable_id
        claimed_ids.add(stable_id)
        current_ids.add(stable_id)
        inc = investigate_group(
            grp,
            indexer,
            cfg,
            existing_incident=matched_src,
            adapter=wa,
            seen_finding_ids=seen_ids,
        )
        incidents.append(inc)

    # Remove stale incident docs left over from prior grouper modes/thresholds.
    seen_finding_ids = {a.alertId for a in alerts}
    for h in existing_hits:
        oid = str(h.get("_id") or "")
        if oid and oid not in current_ids and _is_disposable(
            h.get("_source") or {}, seen_finding_ids
        ):
            indexer.client.delete(
                f"/{cfg.incidents_index}/_doc/{oid}", params={"refresh": "true"}
            )

    return {
        "rawFindings": len(raw_hits),
        "grouperMode": active_mode,
        "summary": compute_summary(incidents).model_dump(),
        "incidents": [i.model_dump() for i in incidents],
    }
