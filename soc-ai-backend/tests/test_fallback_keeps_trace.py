from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.agent_investigator import investigate_incident_agentic
from app.config import Settings
from app.models import AgentTraceStep
from app.wazuh_adapter import WazuhAdapter
from test_agentic_investigation import FakeAgenticIndexer, ScriptedLLMClient, _seed_ssh_env


def test_fallback_keeps_the_earlier_investigation_and_adds_one_notice() -> None:
    cfg = Settings()
    idx = FakeAgenticIndexer()
    inc = _seed_ssh_env(idx, cfg)
    inc.agentTrace = [
        AgentTraceStep(
            agent="Log Investigation Agent", role="Kanıt Toplama", tool="query_ip_events", finding="x", durationMs=1
        )
    ]
    idx.index_doc(cfg.incidents_index, inc.id, inc.model_dump())

    for _ in range(2):
        out = investigate_incident_agentic(
            inc.id,
            idx,  # type: ignore[arg-type]
            cfg,
            adapter=WazuhAdapter(idx, cfg),  # type: ignore[arg-type]
            llm_client=ScriptedLLMClient(fail_with=RuntimeError("503")),  # type: ignore[arg-type]
        )
        tools = [s["tool"] for s in out["incident"]["agentTrace"]]
        assert tools == ["query_ip_events", "fallback_anchor_verify"]


def test_setup_scripts_pass_the_env_file_to_the_backend() -> None:
    deploy = ROOT.parent / "deploy" / "wazuh-5.0"
    for name in ("setup-wazuh-local.sh", "setup-wazuh-local.ps1"):
        text = (deploy / name).read_text(encoding="utf-8")
        assert "env_file:" in text and "/.env" in text and "required: false" in text
