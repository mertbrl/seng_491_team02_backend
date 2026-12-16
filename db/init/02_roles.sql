-- SENG 491-492 Group 02: Least-Privilege PostgreSQL Roles (SDD v1.4 Table 17, SR-6, DR-2, DR-5)

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_analyst_ro') THEN
        CREATE ROLE role_analyst_ro NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_pipeline_rw') THEN
        CREATE ROLE role_pipeline_rw NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_llm_writer') THEN
        CREATE ROLE role_llm_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_rw') THEN
        CREATE ROLE role_admin_rw NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO role_analyst_ro, role_pipeline_rw, role_llm_writer, role_admin_rw;

-- 1. role_analyst_ro: M8 Analyst JWT sessions
-- Read operational tables + v_latest_feedback; INSERT-only on feedback; update own lang_pref/error_verbosity.
GRANT SELECT ON
    scenario_splits,
    events,
    scores_decisions,
    attributions,
    incidents,
    explanations,
    knowledge_entries,
    model_runs,
    reports,
    system_config,
    v_latest_feedback
TO role_analyst_ro;
GRANT SELECT (user_id, username, role, lang_pref, error_verbosity, created_at) ON users TO role_analyst_ro;
GRANT UPDATE (lang_pref, error_verbosity) ON users TO role_analyst_ro;
GRANT INSERT ON feedback TO role_analyst_ro;

-- 2. role_pipeline_rw: M1-M5, M7 batch workers
-- Read all 15 tables + v_latest_feedback; write operational/pipeline tables ONLY (never users, system_config, config_changes).
GRANT SELECT ON ALL TABLES IN SCHEMA public TO role_pipeline_rw;
GRANT INSERT, UPDATE ON
    scenario_splits,
    events,
    scores_decisions,
    attributions,
    incidents,
    model_runs,
    jobs,
    reports,
    explanation_reviews
TO role_pipeline_rw;
GRANT USAGE, SELECT ON SEQUENCE scores_decisions_score_id_seq, attributions_attr_id_seq TO role_pipeline_rw;

-- 3. role_llm_writer: Isolated M6 worker (SR-6)
-- Read evidence tables; INSERT/UPDATE on explanations ONLY.
GRANT SELECT ON
    events,
    scores_decisions,
    attributions,
    incidents,
    knowledge_entries
TO role_llm_writer;
GRANT SELECT, INSERT, UPDATE ON explanations TO role_llm_writer;

-- 4. role_admin_rw: M8 Admin JWT sessions
-- Read all 15 tables + views; write admin/config/user tables; INSERT-only on config_changes; DELETE revoked on audit/feedback.
GRANT SELECT ON ALL TABLES IN SCHEMA public TO role_admin_rw;
GRANT INSERT, UPDATE ON
    users,
    system_config,
    jobs,
    reports,
    model_runs,
    knowledge_entries,
    explanation_reviews
TO role_admin_rw;
GRANT INSERT ON config_changes TO role_admin_rw;
GRANT USAGE, SELECT ON SEQUENCE config_changes_change_id_seq TO role_admin_rw;

-- DR-5 / FR-1.3.3: Preserve immutable audit & feedback history
REVOKE DELETE ON config_changes, feedback FROM role_analyst_ro, role_pipeline_rw, role_llm_writer, role_admin_rw;
