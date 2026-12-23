from __future__ import annotations

import datetime as dt
import json
from collections import Counter
from typing import Any

from .models import Incident
from .wazuh_adapter import WazuhAdapter, behavior_key

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_incident_alerts",
            "description": "Bu incident kümesine ait Wazuh/Suricata finding özet dağılımını (titleCounts, severityCounts) ve en yüksek önem dereceli + ilk/son kayıtları getirir.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 50}
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_ip_events",
            "description": "Belirli bir kaynak IP adresinin Wazuh Events indeksindeki yüksek sinyalli ham log kayıtlarını getirir (başarılı girişler, HTTP istekleri, ağ akışları vb.).",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_ip": {"type": "string"},
                    "limit": {"type": "integer", "default": 25, "minimum": 1, "maximum": 50},
                },
                "required": ["source_ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_host_timeline",
            "description": "Küme dışındaki komşu loglar dahil, belirtilen host üzerindeki olay zaman çizelgesini getirir (karışık/eksik küme kör noktasını kapatmak için).",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "minutes_before": {"type": "integer", "default": 15, "minimum": 1, "maximum": 180},
                    "minutes_after": {"type": "integer", "default": 15, "minimum": 1, "maximum": 180},
                    "limit": {"type": "integer", "default": 25, "minimum": 1, "maximum": 50},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "count_similar_past_events",
            "description": "Aynı kaynak IP'nin aynı host üzerinde son N gündeki etkinliğini özetler: kaç kayıt, kaç farklı gün, hangi davranışlar (behaviorCounts) ve bu olayda geçmişte hiç görülmemiş davranışlar (newBehaviors).",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_ip": {"type": "string"},
                    "host": {"type": "string"},
                    "lookback_days": {"type": "integer", "default": 30, "minimum": 1, "maximum": 90},
                },
                "required": ["source_ip", "host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_evidence_doc",
            "description": "Bir kanıt belge ID değerinin canlı Wazuh Indexer'da gerçekten var olup olmadığını doğrular.",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_index": {"type": "string"},
                    "doc_id": {"type": "string"},
                },
                "required": ["source_index", "doc_id"],
            },
        },
    },
]

_SEV_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _parse_ts(ts: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _fmt_ts(val: dt.datetime) -> str:
    return val.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _compact_hit(hit: dict[str, Any]) -> dict[str, Any]:
    src = hit.get("_source") or {}
    wazuh = src.get("wazuh") or {}
    rule = wazuh.get("rule") or {}
    integration = wazuh.get("integration") or {}
    event = src.get("event") or {}
    source_obj = src.get("source") or {}
    name = str(integration.get("name") or "").lower()
    src_label = "Suricata" if "suricata" in name else "Wazuh"
    return {
        "sourceIndex": str(hit.get("_index") or ""),
        "docId": str(hit.get("_id") or ""),
        "timestamp": str(src.get("@timestamp") or ""),
        "source": src_label,
        "host": str((wazuh.get("agent") or {}).get("name") or ""),
        "sourceIp": str(source_obj.get("ip") or ""),
        "user": str((src.get("user") or {}).get("name") or ""),
        "severity": str(rule.get("level") or "").lower(),
        "title": str(rule.get("title") or event.get("action") or ""),
        "outcome": str(event.get("outcome") or "").lower(),
        "action": str(event.get("action") or "").lower(),
        "summary": str(event.get("original") or rule.get("title") or "")[:180],
    }


def hit_priority(row: dict[str, Any]) -> tuple[int, int, int, str]:
    """Ranks high-signal SOC events ahead of repetitive low/medium scanning noise."""
    sev = _SEV_RANK.get(str(row.get("severity") or "").lower(), 0)
    outcome_ok = 1 if str(row.get("outcome") or "").lower() == "success" else 0
    blob = " ".join(
        [
            str(row.get("sourceIndex") or ""),
            str(row.get("action") or ""),
            str(row.get("title") or ""),
            str(row.get("summary") or ""),
        ]
    ).lower()
    high_signal_kw = (
        "system-activity",
        "file_access",
        "process_started",
        "post ",
        " 200 ",
        "accepted ",
        "ssh_login",
        "/etc/passwd",
        "/etc/shadow",
        "authorized_keys",
    )
    kw_score = sum(1 for kw in high_signal_kw if kw in blob)
    return (sev, kw_score, outcome_ok, str(row.get("timestamp") or ""))


def _select_representative_rows(
    rows: list[dict[str, Any]], limit: int
) -> list[dict[str, Any]]:
    """
    Picks rows so that every distinct behavior is shown before any behavior is repeated,
    rarest first. One process start after 30 identical 404s is the row that matters, and it
    has no rule severity of its own. Returned in time order.
    """
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in rows:
        key = (str(r.get("action")), str(r.get("outcome")), str(r.get("title")))
        groups.setdefault(key, []).append(r)
    ordered = sorted(groups.values(), key=lambda g: (len(g), str(g[0].get("timestamp") or "")))
    for g in ordered:
        g.sort(key=hit_priority, reverse=True)
    picked: list[dict[str, Any]] = []
    depth = 0
    while len(picked) < min(limit, len(rows)):
        for g in ordered:
            if depth < len(g) and len(picked) < limit:
                picked.append(g[depth])
        depth += 1
    return sorted(picked, key=lambda r: str(r.get("timestamp") or ""))


def _without_duplicate_events(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A finding copies its event; keep the finding and drop the event it was made from."""
    covered = {
        str(((h.get("_source") or {}).get("event") or {}).get("doc_id") or "") for h in hits
    }
    return [h for h in hits if str(h.get("_id") or "") not in covered]


def _behavior_counts(hits: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(behavior_key(h.get("_source") or {}) for h in hits).most_common(15))


MAX_TOOL_CHARS = 9500


def _to_json(payload: dict[str, Any], rows_key: str, limit: int) -> tuple[str, list[dict[str, Any]]]:
    """
    Serializes with as many rows as fit. Cutting the text instead would drop the newest
    rows, which is where the result of an attack is.
    """
    rows = payload.pop(rows_key)
    while True:
        shown = _select_representative_rows(rows, limit)
        body = {**payload, "returned": len(shown), rows_key: shown}
        text = json.dumps(body, ensure_ascii=False)
        if len(text) <= MAX_TOOL_CHARS or limit <= 1:
            return text, shown
        limit = max(1, min(limit - 1, limit * MAX_TOOL_CHARS // len(text)))


class AgentToolExecutor:
    """Executes read-only Wazuh Indexer tools on behalf of the Log Investigation Agent."""

    def __init__(self, adapter: WazuhAdapter, incident: Incident) -> None:
        self.adapter = adapter
        self.incident = incident
        self.tools_called: list[str] = []
        self.observed_docs: dict[str, dict[str, str]] = {}
        self.historical_baseline: dict[str, Any] | None = None
        self._call_cache: set[str] = set()

    def _remember(self, item: dict[str, Any], is_baseline: bool = False) -> None:
        doc_id = str(item.get("docId") or "")
        src_idx = str(item.get("sourceIndex") or "")
        if not doc_id or not src_idx:
            return
        self.observed_docs[doc_id] = {
            "sourceIndex": src_idx,
            "timestamp": str(item.get("timestamp") or self.incident.lastSeen),
            "source": str(item.get("source") or "Wazuh"),
            "severity": str(item.get("severity") or "").lower(),
            "outcome": str(item.get("outcome") or "").lower(),
            "action": str(item.get("action") or "").lower(),
            "title": str(item.get("title") or ""),
            "summary": str(item.get("summary") or item.get("original") or item.get("title") or "")[:180],
            "isBaseline": "1" if is_baseline else "",
        }

    def member_behavior_counts(self) -> dict[str, int]:
        return _behavior_counts(
            self.adapter.fetch_findings_by_ids(self.incident.memberFindingIds, size=500)
        )

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        cache_key = f"{name}:{json.dumps(arguments, sort_keys=True, ensure_ascii=False)}"
        if cache_key in self._call_cache:
            return json.dumps(
                {
                    "cached": True,
                    "note": (
                        "Bu arac ayni argumanlarla daha once cagrildi; onceki sonuca dayanarak "
                        "farkli bir araca gec veya nihai JSON ozetini uret."
                    ),
                },
                ensure_ascii=False,
            )
        self._call_cache.add(cache_key)
        self.tools_called.append(name)

        rows_key: str | None = None
        try:
            if name == "get_incident_alerts":
                limit = max(1, min(50, int(arguments.get("limit", 20))))
                hits = self.adapter.fetch_findings_by_ids(
                    self.incident.memberFindingIds, size=500
                )
                member_total = len(hits)
                all_rows = [_compact_hit(h) for h in hits]
                title_counts = dict(
                    Counter(r["title"] for r in all_rows if r.get("title")).most_common(12)
                )
                sev_counts = dict(
                    Counter(r["severity"] or "unknown" for r in all_rows)
                )
                payload: dict[str, Any] = {
                    "totalMembers": len(self.incident.memberFindingIds),
                    "totalMatched": member_total,
                    "titleCounts": title_counts,
                    "severityCounts": sev_counts,
                    "behaviorCounts": _behavior_counts(hits),
                    "alerts": all_rows,
                }
                rows_key = "alerts"
            elif name == "query_ip_events":
                ip = str(arguments.get("source_ip") or self.incident.sourceIp)
                limit = max(1, min(50, int(arguments.get("limit", 25))))
                hits = self.adapter.fetch_events_by_ip(ip, size=300)
                all_rows = [_compact_hit(h) for h in hits]
                payload = {
                    "sourceIp": ip,
                    "totalMatched": len(all_rows),
                    "behaviorCounts": _behavior_counts(hits),
                    "events": all_rows,
                }
                rows_key = "events"
            elif name == "query_host_timeline":
                host = str(arguments.get("host") or self.incident.host)
                mins_b = max(1, min(180, int(arguments.get("minutes_before", 15))))
                mins_a = max(1, min(180, int(arguments.get("minutes_after", 15))))
                limit = max(1, min(50, int(arguments.get("limit", 25))))
                t_first = _parse_ts(self.incident.firstSeen)
                t_last = _parse_ts(self.incident.lastSeen)
                start_ts = _fmt_ts(t_first - dt.timedelta(minutes=mins_b)) if t_first else None
                end_ts = _fmt_ts(t_last + dt.timedelta(minutes=mins_a)) if t_last else None
                hits = _without_duplicate_events(
                    self.adapter.fetch_host_timeline(
                        host, start_ts=start_ts, end_ts=end_ts, size=500
                    )
                )
                # Another source's activity on the same host is another incident: name it, do not
                # let it crowd out or blend into this one. query_ip_events can look it up.
                others: Counter[str] = Counter()
                own: list[dict[str, Any]] = []
                for h in hits:
                    ip = str(((h.get("_source") or {}).get("source") or {}).get("ip") or "")
                    if ip and ip != self.incident.sourceIp:
                        others[ip] += 1
                    else:
                        own.append(h)
                hits = own
                all_rows = [_compact_hit(h) for h in hits]
                for row in all_rows:
                    if row["sourceIp"]:
                        continue
                    row["note"] = (
                        "olaydan ONCE, bu olayin sonucu olamaz"
                        if row["timestamp"] < self.incident.firstSeen
                        else "kaynak IP yok, bag ayrica gosterilmeli"
                    )
                payload = {
                    "host": host,
                    "otherSourcesOnHost": dict(others.most_common(10)),
                    "windowStart": start_ts,
                    "windowEnd": end_ts,
                    "totalMatched": len(all_rows),
                    "behaviorCounts": _behavior_counts(hits),
                    "timeline": all_rows,
                }
                rows_key = "timeline"
            elif name == "count_similar_past_events":
                ip = str(arguments.get("source_ip") or self.incident.sourceIp)
                host = str(arguments.get("host") or self.incident.host)
                days = max(1, min(90, int(arguments.get("lookback_days", 30))))
                res = self.adapter.count_similar_past_events(
                    source_ip=ip,
                    host=host,
                    before_ts=self.incident.firstSeen,
                    lookback_days=days,
                )
                members = self.adapter.fetch_findings_by_ids(
                    self.incident.memberFindingIds, size=200
                )
                now_seen = {behavior_key(h.get("_source") or {}) for h in members}
                res["newBehaviors"] = sorted(now_seen - set(res["behaviorCounts"]))
                # The incident's own source and host decide; other lookups are only context.
                if ip == self.incident.sourceIp and host == self.incident.host:
                    self.historical_baseline = res
                for s in res.get("samples") or []:
                    self._remember(
                        {
                            "sourceIndex": s["sourceIndex"],
                            "docId": s["docId"],
                            "timestamp": s["timestamp"],
                            "source": "Wazuh",
                            "summary": s["original"],
                        },
                        is_baseline=True,
                    )
                payload = res
            elif name == "verify_evidence_doc":
                s_idx = str(arguments.get("source_index") or "")
                d_id = str(arguments.get("doc_id") or "")
                doc = self.adapter.verify_document(s_idx, d_id) if (s_idx and d_id) else None
                found = bool(doc and doc.get("found"))
                if found and doc:
                    row = _compact_hit(doc)
                    self._remember(row)
                payload = {"sourceIndex": s_idx, "docId": d_id, "found": found}
            else:
                payload = {"error": f"Unknown tool: {name}"}
        except Exception as exc:
            payload = {"error": str(exc)}

        if rows_key is None or "error" in payload:
            return json.dumps(payload, ensure_ascii=False)
        serialized, shown = _to_json(payload, rows_key, limit)
        for row in shown:
            self._remember(row)
        return serialized
