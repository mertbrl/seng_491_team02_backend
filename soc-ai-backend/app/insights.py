"""What the analyst's own earlier work and the other open incidents say about an incident. No LLM."""
from __future__ import annotations

import datetime as dt
from statistics import median
from typing import Any

from .models import CanonicalAlert, Incident

SAME_USER_HOURS = 24
SAME_HOST_HOURS = 2
MAX_STRONG = 5
MAX_SAME_HOST = 3
# Shared by unrelated activity on every machine, so they connect nothing.
GENERIC_USERS = {"root", "www-data", "nobody", "system"}


def _ts(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _gap_hours(a: Incident, b: Incident) -> float:
    """Time between two incidents; 0 when they overlap."""
    first, second = sorted((a, b), key=lambda i: i.firstSeen)
    return max(0.0, (_ts(second.firstSeen) - _ts(first.lastSeen)).total_seconds() / 3600)


def _duration(seconds: float) -> str:
    if seconds < 90:
        return f"{round(seconds)} saniye"
    if seconds < 90 * 60:
        return f"{round(seconds / 60)} dakika"
    return f"{seconds / 3600:.1f} saat".replace(".", ",")


def quick_facts(alerts: list[CanonicalAlert]) -> list[str]:
    """What an analyst counts first: outcomes, how many accounts, and the rhythm of the alerts."""
    items = sorted(alerts, key=lambda a: a.timestamp)
    facts: list[str] = []

    failed = [a for a in items if a.outcome == "failure"]
    succeeded = [a for a in items if a.outcome == "success"]
    if failed and not succeeded:
        facts.append(f"{len(failed)} denemenin hepsi başarısız" if len(failed) > 1 else "Tek deneme, başarısız")
    elif failed:
        after = sum(a.timestamp > failed[0].timestamp for a in succeeded)
        facts.append(
            f"{len(failed)} başarısız denemeden sonra {after} başarılı"
            if after
            else f"{len(failed)} başarısız, {len(succeeded)} başarılı"
        )

    users = list(dict.fromkeys(a.user[:32] for a in items if a.user))
    if len(users) == 1:
        facts.append(f"Tek kullanıcı: {users[0]}")
    elif users:
        facts.append(f"{len(users)} farklı kullanıcı: {', '.join(users[:4])}{'…' if len(users) > 4 else ''}")

    times = [_ts(a.timestamp).timestamp() for a in items]
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) >= 5 and median(gaps) >= 30 and all(abs(g - median(gaps)) <= 0.2 * median(gaps) for g in gaps):
        facts.append(f"Düzenli aralıklı: iki alarm arası hep yaklaşık {_duration(median(gaps))}")
    elif gaps:
        facts.append(f"{len(items)} alarm, toplam {_duration(times[-1] - times[0])}")
    return facts


def past_decisions(incident: Incident, others: list[Incident]) -> dict[str, Any] | None:
    """Analyst decisions on earlier incidents with the same source and an alert type in common."""
    if incident.sourceIp in ("", "unknown"):
        return None
    types = set(incident.topAlertTypes)
    same = sorted(
        (
            o
            for o in others
            if o.id != incident.id
            and not o.mergedInto
            and o.analystDecision != "pending"
            and o.sourceIp == incident.sourceIp
            and types & set(o.topAlertTypes)
        ),
        key=lambda o: o.lastSeen,
        reverse=True,
    )
    if not same:
        return None
    return {
        "falsePositive": sum(o.analystDecision == "false_positive" for o in same),
        "truePositive": sum(o.analystDecision == "true_positive" for o in same),
        "lastNote": next((o.analystNote for o in same if o.analystNote), None),
        "incidentIds": [o.id for o in same[:5]],
    }


def related_incidents(incident: Incident, others: list[Incident]) -> list[dict[str, Any]]:
    """
    Other incidents that may be the same story, strongest link first. Same-host entries have their
    own places: what happened on the machine after an attack often carries no source IP, and an
    attacker who touched many machines would push it off the list.
    """
    strong: list[tuple[int, float, dict[str, Any]]] = []
    same_host: list[tuple[bool, float, dict[str, Any]]] = []
    for o in others:
        if o.id == incident.id or o.mergedInto:
            continue
        gap = _gap_hours(incident, o)
        if incident.sourceIp == o.sourceIp and o.sourceIp not in ("", "unknown"):
            rank, reason = 0, "Aynı kaynak IP"
        elif (
            incident.targetUser
            and incident.targetUser == o.targetUser
            and o.targetUser not in GENERIC_USERS
            and gap <= SAME_USER_HOURS
        ):
            rank, reason = 1, f"Aynı kullanıcı: {o.targetUser}"
        elif incident.host == o.host and gap <= SAME_HOST_HOURS:
            later = o.firstSeen >= incident.firstSeen
            rank, reason = 2, "Aynı makine, sonrasında" if later else "Aynı makine, öncesinde"
        else:
            continue
        entry = {
            "id": o.id, "title": o.title, "firstSeen": o.firstSeen,
            "reason": reason, "strong": rank < 2,
        }
        if rank < 2:
            strong.append((rank, gap, entry))
        else:
            # What came after matters more than what came before.
            same_host.append((o.firstSeen < incident.firstSeen, gap, entry))
    strong.sort(key=lambda f: f[:2])
    same_host.sort(key=lambda f: f[:2])
    return [f[2] for f in strong[:MAX_STRONG] + same_host[:MAX_SAME_HOST]]


def with_insights(incident: Incident, others: list[Incident]) -> dict[str, Any]:
    return {
        **incident.model_dump(),
        "pastDecisions": past_decisions(incident, others),
        "related": related_incidents(incident, others),
    }
