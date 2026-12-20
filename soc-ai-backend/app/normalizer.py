from __future__ import annotations

from typing import Any, Literal

from .models import CanonicalAlert, Severity

LEVEL_MAP: dict[str, tuple[Severity, float]] = {
    "critical": ("critical", 0.95),
    "high": ("high", 0.80),
    "medium": ("medium", 0.55),
    "low": ("low", 0.30),
    "informational": ("low", 0.15),
}


def _normalize_severity(raw_level: Any) -> tuple[Severity, float]:
    if isinstance(raw_level, str):
        return LEVEL_MAP.get(raw_level.strip().lower(), ("medium", 0.5))
    if isinstance(raw_level, (int, float)):
        if raw_level >= 12:
            return ("critical", 0.95)
        if raw_level >= 9:
            return ("high", 0.80)
        if raw_level >= 5:
            return ("medium", 0.55)
        return ("low", 0.30)
    return ("medium", 0.5)


def _detect_source(src: dict[str, Any]) -> Literal["Wazuh", "Suricata"]:
    wazuh = src.get("wazuh") or {}
    integration = wazuh.get("integration") or {}
    name = str(integration.get("name") or "").lower()
    decoders = [str(d).lower() for d in (integration.get("decoders") or [])]
    tags = [str(t).lower() for t in ((wazuh.get("rule") or {}).get("tags") or [])]
    if "suricata" in name or any("suricata" in d for d in decoders) or any(
        "suricata" in t for t in tags
    ):
        return "Suricata"
    return "Wazuh"


def _extract_mitre_techniques(rule: dict[str, Any]) -> list[str]:
    mitre = rule.get("mitre") or {}
    techniques: list[str] = []
    for bucket in ("subtechnique", "technique"):
        ids = (mitre.get(bucket) or {}).get("id") or []
        if isinstance(ids, str):
            ids = [ids]
        for tid in ids:
            t = str(tid).strip()
            if t and t not in techniques:
                techniques.append(t)
    return techniques


def normalize_wcs_finding(hit: dict[str, Any]) -> CanonicalAlert:
    """Normalizes a live Wazuh 5.0 WCS finding hit into CanonicalAlert."""
    src: dict[str, Any] = hit.get("_source") or {}
    wazuh = src.get("wazuh") or {}
    rule = wazuh.get("rule") or {}
    agent = wazuh.get("agent") or {}
    integration = wazuh.get("integration") or {}
    event = src.get("event") or {}
    source_obj = src.get("source") or {}
    dest_obj = src.get("destination") or {}
    user_obj = src.get("user") or {}

    severity, severity_score = _normalize_severity(rule.get("level"))
    source_name = _detect_source(src)
    rule_id = str(rule.get("id") or "unknown")
    host = (
        str(agent.get("name") or "")
        or str((agent.get("host") or {}).get("hostname") or "")
        or "unknown-host"
    )
    source_ip = str(source_obj.get("ip") or "unknown")
    category = str(integration.get("category") or "other")

    return CanonicalAlert(
        alertId=str(hit.get("_id") or ""),
        sourceIndex=str(hit.get("_index") or ""),
        timestamp=str(src.get("@timestamp") or ""),
        source=source_name,
        alertTypeKey=f"{source_name.lower()}:{rule_id}",
        title=str(rule.get("title") or event.get("action") or "Security Finding"),
        severity=severity,
        severityScore=severity_score,
        host=host,
        agentId=str(agent.get("id") or ""),
        sourceIp=source_ip,
        destIp=str(dest_obj.get("ip")) if dest_obj.get("ip") else None,
        destPort=int(dest_obj["port"]) if dest_obj.get("port") is not None else None,
        user=str(user_obj.get("name")) if user_obj.get("name") else None,
        category=category,
        action=str(event.get("action")) if event.get("action") else None,
        outcome=str(event.get("outcome")) if event.get("outcome") else None,
        mitreTechniques=_extract_mitre_techniques(rule),
        description=str(rule.get("description") or rule.get("title") or ""),
        original=str(event.get("original") or ""),
    )
