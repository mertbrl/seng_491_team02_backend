from __future__ import annotations

import datetime as dt
from typing import Any

import httpx

from .config import Settings

MAX_CASE_COMMENTS = 20


def utc_now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    )


class WazuhIndexerClient:
    def __init__(self, cfg: Settings) -> None:
        self.cfg = cfg
        self.client = httpx.Client(
            base_url=cfg.indexer_url,
            auth=(cfg.indexer_user, cfg.indexer_password),
            verify=cfg.verify_ssl,
            timeout=15.0,
            headers={"Content-Type": "application/json"},
        )

    def close(self) -> None:
        self.client.close()

    def cluster_health(self) -> dict[str, Any]:
        resp = self.client.get("/_cluster/health")
        resp.raise_for_status()
        return resp.json()

    def ensure_soc_indices(self) -> None:
        mappings = {
            self.cfg.incidents_index: {
                "mappings": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "verdict": {"type": "keyword"},
                        "caseStatus": {"type": "keyword"},
                        "caseSyncStatus": {"type": "keyword"},
                        "mergedInto": {"type": "keyword"},
                        "analystDecision": {"type": "keyword"},
                        "host": {"type": "keyword"},
                        "sourceIp": {"type": "keyword"},
                        "anchorFindingId": {"type": "keyword"},
                        "anchorFindingIndex": {"type": "keyword"},
                        "firstSeen": {"type": "date"},
                        "lastSeen": {"type": "date"},
                        "updatedAt": {"type": "date"},
                    }
                }
            },
            self.cfg.investigations_index: {
                "mappings": {
                    "properties": {
                        "incidentId": {"type": "keyword"},
                        "createdAt": {"type": "date"},
                        "verdict": {"type": "keyword"},
                    }
                }
            },
        }
        for index_name, body in mappings.items():
            head = self.client.head(f"/{index_name}")
            if head.status_code == 404:
                create = self.client.put(f"/{index_name}", json=body)
                if create.status_code not in (200, 201):
                    # Ignore race condition if already created.
                    if "resource_already_exists_exception" not in create.text:
                        create.raise_for_status()

    def search(
        self,
        index_pattern: str,
        query: dict[str, Any],
        size: int = 500,
        sort: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {"query": query, "size": size}
        if sort:
            body["sort"] = sort
        resp = self.client.post(f"/{index_pattern}/_search", json=body)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return resp.json().get("hits", {}).get("hits", [])

    def search_newest(
        self,
        index_pattern: str,
        query: dict[str, Any],
        limit: int,
        page_size: int = 1000,
    ) -> list[dict[str, Any]]:
        """Reads the newest `limit` docs page by page (scroll) and returns them oldest first."""
        body = {
            "query": query,
            "size": min(page_size, limit),
            "sort": [{"@timestamp": "desc"}],
        }
        resp = self.client.post(
            f"/{index_pattern}/_search", params={"scroll": "1m"}, json=body
        )
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        data = resp.json()
        scroll_id = data.get("_scroll_id")
        hits: list[dict[str, Any]] = []
        try:
            page = data.get("hits", {}).get("hits", [])
            while page:
                hits.extend(page)
                if len(hits) >= limit or not scroll_id:
                    break
                resp = self.client.post(
                    "/_search/scroll", json={"scroll": "1m", "scroll_id": scroll_id}
                )
                resp.raise_for_status()
                data = resp.json()
                scroll_id = data.get("_scroll_id") or scroll_id
                page = data.get("hits", {}).get("hits", [])
        finally:
            if scroll_id:
                try:
                    self.client.request(
                        "DELETE", "/_search/scroll", json={"scroll_id": scroll_id}
                    )
                except httpx.HTTPError:
                    pass  # The scroll context expires by itself after 1m.
        return hits[:limit][::-1]

    def count(self, index_pattern: str, query: dict[str, Any] | None = None) -> int:
        body = {"query": query} if query else {}
        resp = self.client.post(f"/{index_pattern}/_count", json=body)
        if resp.status_code == 404:
            return 0
        resp.raise_for_status()
        return int(resp.json().get("count", 0))

    def get_doc(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        resp = self.client.get(f"/{index_name}/_doc/{doc_id}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        if not data.get("found"):
            return None
        return data

    def index_doc(
        self,
        index_name: str,
        doc_id: str,
        body: dict[str, Any],
        refresh: bool = True,
    ) -> dict[str, Any]:
        params = {"refresh": "true"} if refresh else {}
        resp = self.client.put(f"/{index_name}/_doc/{doc_id}", params=params, json=body)
        resp.raise_for_status()
        return resp.json()

    def create_stream_doc(
        self,
        stream_name: str,
        doc_id: str,
        body: dict[str, Any],
        refresh: bool = False,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Idempotently inserts into a data stream using _create. Returns (created, result)."""
        params = {"refresh": "true"} if refresh else {}
        resp = self.client.put(
            f"/{stream_name}/_create/{doc_id}", params=params, json=body
        )
        if resp.status_code == 409:
            return False, None
        resp.raise_for_status()
        return True, resp.json()

    def delete_by_ids(self, target: str, doc_ids: list[str]) -> int:
        if not doc_ids:
            return 0
        resp = self.client.post(
            f"/{target}/_delete_by_query",
            params={"refresh": "true", "conflicts": "proceed"},
            json={"query": {"ids": {"values": doc_ids}}},
        )
        if resp.status_code == 404:
            return 0
        resp.raise_for_status()
        return int(resp.json().get("deleted", 0))

    def refresh(self, target: str) -> None:
        resp = self.client.post(f"/{target}/_refresh")
        if resp.status_code not in (200, 404):
            resp.raise_for_status()

    def update_finding_case(
        self,
        backing_index: str,
        doc_id: str,
        case_obj: dict[str, Any],
    ) -> dict[str, Any]:
        """Writes wazuh.case directly onto the data stream backing index document."""
        resp = self.client.post(
            f"/{backing_index}/_update/{doc_id}",
            params={"refresh": "true"},
            json={"doc": {"wazuh": {"case": case_obj}}},
        )
        resp.raise_for_status()
        return resp.json()

    def append_case_comment(
        self,
        backing_index: str,
        doc_id: str,
        status: str,
        author: str,
        comment: str,
    ) -> dict[str, Any]:
        existing = self.get_doc(backing_index, doc_id)
        if not existing:
            raise FileNotFoundError(
                f"Anchor finding not found: {backing_index}/{doc_id}"
            )
        source = existing.get("_source", {})
        wazuh = source.get("wazuh", {})
        case_obj = dict(wazuh.get("case") or {})
        now = utc_now_iso()
        comments = list(case_obj.get("comments") or [])
        comments.append(
            {
                "author": author,
                "comment": comment,
                "created_at": now,
                "updated_at": now,
            }
        )
        case_obj["comments"] = comments[-MAX_CASE_COMMENTS:]
        case_obj["status"] = status
        case_obj["updated_at"] = now
        if "created_at" not in case_obj:
            case_obj["created_at"] = now
        if "user" not in case_obj:
            case_obj["user"] = {"name": author}
        return self.update_finding_case(backing_index, doc_id, case_obj)
