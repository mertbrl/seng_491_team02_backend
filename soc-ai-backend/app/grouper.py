from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .models import CanonicalAlert


@dataclass
class AlertGroup:
    incident_id: str
    alerts: list[CanonicalAlert]
    anchor: CanonicalAlert
    host: str
    source_ip: str
    first_seen: str
    last_seen: str
    grouping_method: str


def _deterministic_incident_id(host: str, source_ip: str) -> str:
    digest = hashlib.sha1(f"{host}|{source_ip}".encode("utf-8")).hexdigest()[:8].upper()
    return f"INC-{digest}"


def _pick_anchor(alerts: list[CanonicalAlert]) -> CanonicalAlert:
    """Selects highest-severity alert, tie-breaking on earliest timestamp."""
    return sorted(
        alerts,
        key=lambda a: (-a.severityScore, a.timestamp, a.alertId),
    )[0]


def group_alerts(alerts: list[CanonicalAlert]) -> list[AlertGroup]:
    """Baseline entity correlation grouper (drop-in replacement point for AlertBERT)."""
    buckets: dict[tuple[str, str], list[CanonicalAlert]] = {}
    for alert in alerts:
        key = (alert.host, alert.sourceIp)
        buckets.setdefault(key, []).append(alert)

    groups: list[AlertGroup] = []
    for (host, source_ip), items in buckets.items():
        items_sorted = sorted(items, key=lambda a: a.timestamp)
        anchor = _pick_anchor(items_sorted)
        groups.append(
            AlertGroup(
                incident_id=_deterministic_incident_id(host, source_ip),
                alerts=items_sorted,
                anchor=anchor,
                host=host,
                source_ip=source_ip,
                first_seen=items_sorted[0].timestamp,
                last_seen=items_sorted[-1].timestamp,
                grouping_method="Entity Korelasyonu (baseline; AlertBERT uyarlama noktası)",
            )
        )

    # Sort highest severity and largest alert volume first.
    groups.sort(key=lambda g: (-g.anchor.severityScore, -len(g.alerts), g.incident_id))
    return groups
