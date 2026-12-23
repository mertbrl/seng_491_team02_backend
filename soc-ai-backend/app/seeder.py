from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
from typing import Any

from .config import Settings
from .demo_scenarios import DemoRecord, build_demo_records, build_followup_records
from .indexer_client import WazuhIndexerClient, utc_now_iso

# Lists every document a seed run wrote, so a reset never has to guess what is demo data.
MANIFEST_INDEX = "soc-ai-demo-manifest"


def _doc_id(*parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).digest()[:16]
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _manager_cluster(indexer: WazuhIndexerClient) -> dict[str, str]:
    """
    Cluster name and node as the running manager reports them. Every Findings view of the Wazuh
    dashboard filters on this name, so records without it stay invisible there.
    """
    hits = indexer.search(
        "wazuh-metrics-*",
        {"exists": {"field": "wazuh.cluster.name"}},
        size=1,
        sort=[{"@timestamp": "desc"}],
    )
    cluster = hits[0]["_source"]["wazuh"]["cluster"] if hits else {}
    return {"name": cluster.get("name") or "wazuh", "node": cluster.get("node") or "manager"}


def seed_demo_scenarios(
    indexer: WazuhIndexerClient, now: dt.datetime | None = None
) -> dict[str, Any]:
    """Writes the synthetic lab telemetry into the Wazuh 5.0 event and finding data streams."""
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    return _write_records(indexer, now, build_demo_records(now))


def seed_followup_alerts(
    indexer: WazuhIndexerClient, now: dt.datetime | None = None
) -> dict[str, Any]:
    """A few new alerts that arrive during the demo; grouping is left to the background worker."""
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    return _write_records(indexer, now, build_followup_records(now))


def _write_records(
    indexer: WazuhIndexerClient, now: dt.datetime, records: list[DemoRecord]
) -> dict[str, Any]:
    run_id = now.strftime("%Y%m%dT%H%M%SZ")
    event_ids = {r.key: _doc_id(run_id, r.key, "event") for r in records}
    finding_ids = {r.key: _doc_id(run_id, r.key, "finding") for r in records if r.rule}

    # Written first: if seeding stops halfway, a reset still knows what to remove.
    indexer.index_doc(
        MANIFEST_INDEX,
        run_id,
        {
            "createdAt": utc_now_iso(),
            "eventIds": list(event_ids.values()),
            "findingIds": list(finding_ids.values()),
        },
    )
    cluster = _manager_cluster(indexer)
    for r in records:
        r.event["wazuh"]["cluster"] = dict(cluster)
        stream = f"wazuh-events-v5-{r.stream}"
        _, res = indexer.create_stream_doc(stream, event_ids[r.key], r.event)
        if r.rule is None:
            continue
        finding = copy.deepcopy(r.event)
        finding["event"]["doc_id"] = event_ids[r.key]
        finding["event"]["index"] = (res or {}).get("_index") or stream
        finding["wazuh"]["rule"] = copy.deepcopy(r.rule)
        indexer.create_stream_doc(
            f"wazuh-findings-v5-{r.stream}", finding_ids[r.key], finding
        )
    indexer.refresh("wazuh-events-v5-*,wazuh-findings-v5-*")
    return {
        "runId": run_id,
        "eventsCreated": len(event_ids),
        "findingsCreated": len(finding_ids),
    }


def reset_demo_data(indexer: WazuhIndexerClient, cfg: Settings) -> dict[str, int]:
    """Removes earlier seed runs. Real telemetry and incidents with any real alert stay."""
    runs = indexer.search(MANIFEST_INDEX, {"match_all": {}}, size=500)
    event_ids = [i for r in runs for i in r["_source"]["eventIds"]]
    finding_ids = [i for r in runs for i in r["_source"]["findingIds"]]
    demo_findings = set(finding_ids)
    incident_ids = [
        str(h["_id"])
        for h in indexer.search(cfg.incidents_index, {"match_all": {}}, size=500)
        if h["_source"].get("memberFindingIds")
        and set(h["_source"]["memberFindingIds"]) <= demo_findings
    ]
    result = {
        "events": indexer.delete_by_ids(cfg.events_pattern, event_ids),
        "findings": indexer.delete_by_ids(cfg.findings_pattern, finding_ids),
        "incidents": indexer.delete_by_ids(cfg.incidents_index, incident_ids),
    }
    indexer.delete_by_ids(cfg.investigations_index, [f"{i}-latest" for i in incident_ids])
    indexer.delete_by_ids(MANIFEST_INDEX, [str(r["_id"]) for r in runs])
    return result
