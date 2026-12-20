from __future__ import annotations

import os
from pathlib import Path


def _read_secret_password(secret_path: str, key: str) -> str | None:
    path = Path(secret_path)
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(f"{key}="):
            # Use split('=', 1) so '=' characters inside generated passwords are preserved.
            return line.split("=", 1)[1].strip()
    return None


class Settings:
    def __init__(self) -> None:
        self.indexer_url: str = os.getenv(
            "WAZUH_INDEXER_URL", "https://wazuh.indexer:9200"
        ).rstrip("/")
        self.indexer_user: str = os.getenv("WAZUH_INDEXER_USER", "admin")
        secret_file = os.getenv(
            "WAZUH_INDEXER_SECRET_FILE", "/run/secrets/wazuh-credentials"
        )
        self.indexer_password: str = (
            os.getenv("WAZUH_INDEXER_PASSWORD")
            or _read_secret_password(secret_file, "WAZUH_INDEXER_ADMIN_PASSWORD")
            or ""
        )
        self.verify_ssl: bool = (
            os.getenv("WAZUH_INDEXER_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
        )
        self.ollama_base_url: str | None = (
            os.getenv("OLLAMA_BASE_URL", "").strip() or None
        )
        self.findings_pattern: str = os.getenv(
            "WAZUH_FINDINGS_PATTERN", "wazuh-findings-v5-*"
        )
        self.events_pattern: str = os.getenv(
            "WAZUH_EVENTS_PATTERN", "wazuh-events-v5-*"
        )
        self.incidents_index: str = os.getenv(
            "SOC_AI_INCIDENTS_INDEX", "soc-ai-incidents"
        )
        self.investigations_index: str = os.getenv(
            "SOC_AI_INVESTIGATIONS_INDEX", "soc-ai-investigations"
        )
        self.grouping_window_minutes: int = int(
            os.getenv("SOC_AI_GROUPING_WINDOW_MINUTES", "60")
        )
        self.grouper_mode: str = (
            os.getenv("SOC_AI_GROUPER_MODE", "alertbert").strip().lower()
        )
        self.alertbert_model_dir: str = os.getenv(
            "SOC_AI_ALERTBERT_MODEL_DIR", "/app/models"
        )


settings = Settings()
