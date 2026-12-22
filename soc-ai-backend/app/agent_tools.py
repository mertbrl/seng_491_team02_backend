from __future__ import annotations

import datetime as dt
import json
from collections import Counter
from typing import Any

from .models import Incident
from .wazuh_adapter import WazuhAdapter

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
            "description": "Belirli bir kaynak IP adresinin Wazuh Events indeksindeki yüksek sinyalli ham log kayıtlarını getirir (başarılı giriş, HTTP 200 upload, yedekleme akışı vb.).",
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
            "description": "Son N günde aynı kaynak IP ve host üzerinde tekrar eden geçmiş baseline/yedekleme kayıtlarını sayar (False Positive kontrolü için).",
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
        "webshell",
        "post ",
        " 200 ",
        "accepted password",
        "ssh_login",
        "/etc/passwd",
        "authorized_keys",
        "cmd.php",
    )
    kw_score = sum(1 for kw in high_signal_kw if kw in blob)
    return (sev, kw_score, outcome_ok, str(row.get("timestamp") or ""))


def _select_prioritized_rows(
    rows: list[dict[str, Any]],
    limit: int,
    prefer_crit_high: bool = False,
) -> list[dict[str, Any]]:
    if len(rows) <= limit:
        return sorted(rows, key=lambda r: str(r.get("timestamp") or ""))

    chrono = sorted(rows, key=lambda r: str(r.get("timestamp") or ""))
    picked: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(item: dict[str, Any]) -> None:
        did = str(item.get("docId") or "")
        if did and did in seen:
            return
        if did:
            seen.add(did)
        picked.append(item)

    if prefer_crit_high:
        crit_high = [
            r for r in rows if str(r.get("severity") or "").lower() in ("critical", "high")
        ]
        crit_high.sort(key=hit_priority, reverse=True)
        for item in crit_high[: max(1, limit - 4)]:
            _add(item)
    else:
        ranked = sorted(rows, key=hit_priority, reverse=True)
        for item in ranked[: max(1, limit - 4)]:
            _add(item)

    # Always keep earliest 2 and latest 2 records for timeline boundaries
    for item in chrono[:2] + chrono[-2:]:
        if len(picked) >= limit:
            break
        _add(item)

    # Fill any remaining slots with highest-priority unselected rows
    if len(picked) < limit:
        for item in sorted(rows, key=hit_priority, reverse=True):
            if len(picked) >= limit:
                break
            _add(item)

    picked.sort(key=lambda r: str(r.get("timestamp") or ""))
    return picked[:limit]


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

        try:
            if name == "get_incident_alerts":
                limit = max(1, min(50, int(arguments.get("limit", 20))))
                hits = self.adapter.fetch_findings_by_ids(
                    self.incident.memberFindingIds, size=max(limit, 100)
                )
                all_rows = [_compact_hit(h) for h in hits]
                title_counts = dict(
                    Counter(r["title"] for r in all_rows if r.get("title")).most_common(12)
                )
                sev_counts = dict(
                    Counter(r["severity"] or "unknown" for r in all_rows)
                )
                selected = _select_prioritized_rows(
                    all_rows, limit=limit, prefer_crit_high=True
                )
                for r in selected:
                    self._remember(r)
                payload: dict[str, Any] = {
                    "totalMembers": len(self.incident.memberFindingIds),
                    "returned": len(selected),
                    "titleCounts": title_counts,
                    "severityCounts": sev_counts,
                    "alerts": selected,
                }
            elif name == "query_ip_events":
                ip = str(arguments.get("source_ip") or self.incident.sourceIp)
                limit = max(1, min(50, int(arguments.get("limit", 25))))
                hits = self.adapter.fetch_events_by_ip(ip, size=max(limit, 100))
                all_rows = [_compact_hit(h) for h in hits]
                selected = _select_prioritized_rows(
                    all_rows, limit=limit, prefer_crit_high=False
                )
                for r in selected:
                    self._remember(r)
                payload = {
                    "sourceIp": ip,
                    "totalMatched": len(all_rows),
                    "returned": len(selected),
                    "events": selected,
                }
            elif name == "query_host_timeline":
                host = str(arguments.get("host") or self.incident.host)
                mins_b = max(1, min(180, int(arguments.get("minutes_before", 15))))
                mins_a = max(1, min(180, int(arguments.get("minutes_after", 15))))
                limit = max(1, min(50, int(arguments.get("limit", 25))))
                t_first = _parse_ts(self.incident.firstSeen)
                t_last = _parse_ts(self.incident.lastSeen)
                start_ts = _fmt_ts(t_first - dt.timedelta(minutes=mins_b)) if t_first else None
                end_ts = _fmt_ts(t_last + dt.timedelta(minutes=mins_a)) if t_last else None
                hits = self.adapter.fetch_host_timeline(
                    host, start_ts=start_ts, end_ts=end_ts, size=max(limit, 100)
                )
                all_rows = [_compact_hit(h) for h in hits]
                selected = _select_prioritized_rows(
                    all_rows, limit=limit, prefer_crit_high=False
                )
                for r in selected:
                    self._remember(r)
                payload = {
                    "host": host,
                    "windowStart": start_ts,
                    "windowEnd": end_ts,
                    "totalMatched": len(all_rows),
                    "returned": len(selected),
                    "timeline": selected,
                }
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

        serialized = json.dumps(payload, ensure_ascii=False)
        if len(serialized) > 9500:
            serialized = serialized[:9500] + ' ...[truncated]'
        return serialized
