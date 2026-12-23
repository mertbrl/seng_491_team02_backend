"""
Groups new alerts and investigates the resulting incidents without anyone pressing a button.

Grouping is free and always on. Investigations cost LLM calls, so they have a daily limit that
survives restarts, a cooldown per incident, a pause after errors and an off switch.
"""
from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .agent_investigator import investigate_incident_agentic
from .case_opener import run_grouping_to_cases
from .config import Settings
from .indexer_client import WazuhIndexerClient
from .llm_client import add_usage_listener
from .models import Incident
from .store_lock import STORE_LOCK
from .wazuh_adapter import WazuhAdapter

log = logging.getLogger("uvicorn.error")
STATE_INDEX = "soc-ai-automation"
MAX_ATTEMPTS = 2


class AlreadyRunning(Exception):
    pass


class Automation:
    def __init__(self, indexer: WazuhIndexerClient, cfg: Settings, adapter: WazuhAdapter) -> None:
        self.indexer, self.cfg, self.adapter = indexer, cfg, adapter
        self._lock = threading.RLock()
        self._running: set[str] = set()
        self._attempts: dict[tuple[str, str, str | None], int] = {}
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="investigate")
        self._stop = threading.Event()
        self._seen: tuple[int, str] | None = None
        self._paused_until = 0.0
        self._last_error: str | None = None
        self._state: dict[str, Any] | None = None
        add_usage_listener(self._on_usage)

    # --- persisted state ---
    def _today(self) -> dict[str, Any]:
        day = dt.date.today().isoformat()
        if self._state is None:
            hit = self.indexer.get_doc(STATE_INDEX, "state")
            self._state = dict(hit["_source"]) if hit else {"enabled": self.cfg.auto_investigate}
        if self._state.get("day") != day:
            self._state = {
                "enabled": self._state["enabled"], "day": day,
                "autoInvestigations": 0, "llmCalls": 0, "llmTokens": 0, "llmCostUsd": 0.0,
            }
        return self._state

    def _save(self) -> None:
        self.indexer.index_doc(STATE_INDEX, "state", dict(self._today()), refresh=False)

    def _on_usage(self, tokens: int, cost: float) -> None:
        with self._lock:
            state = self._today()
            state["llmCalls"] += 1
            state["llmTokens"] += tokens
            state["llmCostUsd"] = round(state["llmCostUsd"] + cost, 6)

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._today()["enabled"] = enabled
            self._paused_until = 0.0
            self._save()

    def status(self) -> dict[str, Any]:
        with self._lock:
            state = dict(self._today())
            limit = self.cfg.auto_daily_limit
            return {
                **state,
                "dailyLimit": limit,
                "limitReached": state["autoInvestigations"] >= limit,
                "running": sorted(self._running),
                "lastError": self._last_error,
            }

    # --- work ---
    def investigate(self, incident_id: str) -> dict[str, Any]:
        """One investigation per incident at a time, whether a person or the worker started it."""
        with self._lock:
            if incident_id in self._running:
                raise AlreadyRunning(incident_id)
            self._running.add(incident_id)
        try:
            return self._run(incident_id)
        finally:
            with self._lock:
                self._running.discard(incident_id)

    def _run(self, incident_id: str) -> dict[str, Any]:
        result = investigate_incident_agentic(
            incident_id=incident_id, indexer=self.indexer, cfg=self.cfg, adapter=self.adapter
        )
        with self._lock:
            failed = result["mode"] == "fallback"
            self._last_error = str(result.get("reason") or "LLM hatası")[:200] if failed else None
            if failed:
                self._paused_until = time.monotonic() + 300
            self._save()
        return result

    def _run_auto(self, incident_id: str) -> None:
        try:
            self._run(incident_id)
        except Exception as exc:  # e.g. the incident was removed by a demo reset
            log.warning("automatic investigation of %s failed: %s", incident_id, exc)
        finally:
            with self._lock:
                self._running.discard(incident_id)

    def group_if_new(self) -> bool:
        newest = self.indexer.search(
            self.cfg.findings_pattern, {"match_all": {}}, size=1, sort=[{"@timestamp": "desc"}]
        )
        seen = (
            self.indexer.count(self.cfg.findings_pattern),
            str(newest[0]["_id"]) if newest else "",
        )
        if seen == self._seen:
            return False
        if seen[0]:
            with STORE_LOCK:
                run_grouping_to_cases(self.indexer, self.cfg, adapter=self.adapter)
        self._seen = seen
        return True

    @staticmethod
    def _attempt_key(inc: Incident) -> tuple[str, str, str | None]:
        """A finished investigation changes investigatedAt and so starts a new count."""
        return inc.id, inc.anchorFindingId, inc.investigatedAt

    def _due(self, inc: Incident) -> bool:
        if inc.analystDecision != "pending" or inc.mergedInto or inc.id in self._running:
            return False
        if self._attempts.get(self._attempt_key(inc), 0) >= MAX_ATTEMPTS:
            return False
        if inc.investigationMode != "llm" or not inc.investigatedAt:
            return True
        if inc.alertsSinceInvestigation == 0:
            return False
        done = dt.datetime.fromisoformat(inc.investigatedAt.replace("Z", "+00:00"))
        age = (dt.datetime.now(dt.timezone.utc) - done).total_seconds()
        return age >= self.cfg.auto_reinvestigate_sec

    def start_due(self) -> list[str]:
        hits = self.indexer.search(self.cfg.incidents_index, {"match_all": {}}, size=500)
        incidents = [Incident.model_validate(h["_source"]) for h in hits]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        incidents.sort(key=lambda i: (rank[i.severity], i.firstSeen))
        started: list[str] = []
        with self._lock:
            state = self._today()
            if not state["enabled"] or not self.cfg.llm_base_url or time.monotonic() < self._paused_until:
                return started
            for inc in incidents:
                if len(self._running) >= 2 or state["autoInvestigations"] >= self.cfg.auto_daily_limit:
                    break
                if not self._due(inc):
                    continue
                key = self._attempt_key(inc)
                self._attempts[key] = self._attempts.get(key, 0) + 1
                self._running.add(inc.id)
                state["autoInvestigations"] += 1
                started.append(inc.id)
            if started:
                self._save()  # before the calls, so a crash cannot reset the count
        for incident_id in started:
            self._pool.submit(self._run_auto, incident_id)
        return started

    def tick(self) -> None:
        self.group_if_new()
        self.start_due()

    def _loop(self) -> None:
        while not self._stop.wait(self.cfg.auto_poll_sec):
            try:
                self.tick()
            except Exception as exc:  # Indexer still starting; the next round tries again
                log.warning("automation round failed: %s", exc)

    def start(self) -> None:
        threading.Thread(target=self._loop, name="automation", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._pool.shutdown(wait=False, cancel_futures=True)
