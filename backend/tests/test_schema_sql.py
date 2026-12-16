"""Contract tests validating the PostgreSQL 15+ schema and least-privilege role scripts."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_SQL = (REPO_ROOT / "db" / "init" / "01_schema.sql").read_text(encoding="utf-8")
ROLES_SQL = (REPO_ROOT / "db" / "init" / "02_roles.sql").read_text(encoding="utf-8")


def test_all_15_sdd_tables_and_view_present():
    expected_tables = [
        "scenario_splits",
        "incidents",
        "events",
        "model_runs",
        "scores_decisions",
        "attributions",
        "explanations",
        "knowledge_entries",
        "users",
        "feedback",
        "config_changes",
        "jobs",
        "reports",
        "explanation_reviews",
        "system_config",
    ]
    for table in expected_tables:
        assert f"CREATE TABLE IF NOT EXISTS {table}" in SCHEMA_SQL
    assert "CREATE OR REPLACE VIEW v_latest_feedback" in SCHEMA_SQL


def test_least_privilege_roles_and_immutability():
    for role in ("role_analyst_ro", "role_pipeline_rw", "role_llm_writer", "role_admin_rw"):
        assert role in ROLES_SQL
    assert "GRANT SELECT, INSERT, UPDATE ON explanations TO role_llm_writer;" in ROLES_SQL
    assert "REVOKE DELETE ON config_changes, feedback" in ROLES_SQL
