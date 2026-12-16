-- SENG 491-492 Group 02: PostgreSQL 15+ Schema (SDD v1.4 Section 6.2)
-- 15 normalized tables, polymorphic target validation triggers, and v_latest_feedback view.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. scenario_splits (SDD 6.2.15)
-- Enforces leakage-free scenario partitioning (DR-3) at DB level.
CREATE TABLE IF NOT EXISTS scenario_splits (
    dataset VARCHAR(16) NOT NULL CHECK (dataset IN ('ait_ads', 'cam_lds')),
    scenario_id VARCHAR(32) NOT NULL,
    split VARCHAR(12) NOT NULL CHECK (split IN ('train', 'val', 'test', 'ood')),
    PRIMARY KEY (dataset, scenario_id)
);

CREATE INDEX IF NOT EXISTS idx_scenario_splits_split ON scenario_splits (split);

-- 2. incidents (SDD 6.2.4)
CREATE TABLE IF NOT EXISTS incidents (
    incident_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    start_ts TIMESTAMPTZ NOT NULL,
    end_ts TIMESTAMPTZ NOT NULL,
    hosts JSONB NOT NULL,
    source_tools JSONB NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count >= 1),
    max_score DOUBLE PRECISION NOT NULL CHECK (max_score >= 0.0 AND max_score <= 1.0),
    paths_involved VARCHAR(16) NOT NULL CHECK (paths_involved IN ('ML', 'NLP', 'ML+NLP')),
    rule_severity VARCHAR(16) NOT NULL CHECK (rule_severity IN ('low', 'medium', 'high', 'critical')),
    llm_severity VARCHAR(16) NULL CHECK (llm_severity IS NULL OR llm_severity IN ('low', 'medium', 'high', 'critical'))
);

CREATE INDEX IF NOT EXISTS idx_incidents_start_ts ON incidents (start_ts);
CREATE INDEX IF NOT EXISTS idx_incidents_max_score ON incidents (max_score);
CREATE INDEX IF NOT EXISTS idx_incidents_rule_severity ON incidents (rule_severity);

-- 3. events (SDD 6.2.1)
CREATE TABLE IF NOT EXISTS events (
    event_id VARCHAR(64) PRIMARY KEY,
    source_record_id VARCHAR(64) NOT NULL,
    content_hash CHAR(64) NOT NULL UNIQUE,
    dataset VARCHAR(16) NOT NULL,
    scenario_id VARCHAR(32) NOT NULL,
    ts_utc TIMESTAMPTZ NOT NULL,
    host VARCHAR(128) NOT NULL,
    source_tool VARCHAR(24) NOT NULL CHECK (source_tool IN ('wazuh', 'suricata', 'aminer')),
    rule_id VARCHAR(64) NULL,
    rule_description TEXT NULL,
    text_fields TEXT NULL,
    numeric_features JSONB NOT NULL,
    derived_label SMALLINT NULL CHECK (derived_label IS NULL OR derived_label IN (0, 1)),
    attack_phase VARCHAR(48) NULL,
    ground_truth_technique VARCHAR(32) NULL,
    incident_id UUID NULL REFERENCES incidents (incident_id) ON DELETE SET NULL,
    CONSTRAINT fk_events_scenario_split
        FOREIGN KEY (dataset, scenario_id)
        REFERENCES scenario_splits (dataset, scenario_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_events_scenario_id ON events (scenario_id);
CREATE INDEX IF NOT EXISTS idx_events_ts_utc ON events (ts_utc);
CREATE INDEX IF NOT EXISTS idx_events_host ON events (host);
CREATE INDEX IF NOT EXISTS idx_events_attack_phase ON events (attack_phase);
CREATE INDEX IF NOT EXISTS idx_events_ground_truth_technique ON events (ground_truth_technique);
CREATE INDEX IF NOT EXISTS idx_events_incident_id ON events (incident_id);

-- 4. model_runs (SDD 6.2.9)
CREATE TABLE IF NOT EXISTS model_runs (
    run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    model_type VARCHAR(32) NOT NULL CHECK (
        model_type IN ('lightgbm', 'xgboost', 'electra', 'tfidf', 'isoforest', 'rule_level', 'rule_id')
    ),
    config_json JSONB NOT NULL,
    random_seed INTEGER NOT NULL,
    threshold_theta DOUBLE PRECISION NULL CHECK (threshold_theta IS NULL OR (threshold_theta >= 0.0 AND threshold_theta <= 1.0)),
    metrics_json JSONB NULL,
    mlflow_uri VARCHAR(255) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. scores_decisions (SDD 6.2.2)
CREATE TABLE IF NOT EXISTS scores_decisions (
    score_id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL REFERENCES events (event_id) ON DELETE CASCADE,
    run_id UUID NOT NULL REFERENCES model_runs (run_id) ON DELETE CASCADE,
    text_run_id UUID NULL REFERENCES model_runs (run_id) ON DELETE SET NULL,
    risk_score DOUBLE PRECISION NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 1.0),
    threshold_used DOUBLE PRECISION NOT NULL CHECK (threshold_used >= 0.0 AND threshold_used <= 1.0),
    path VARCHAR(8) NOT NULL CHECK (path IN ('ML', 'NLP')),
    text_prob DOUBLE PRECISION NULL CHECK (text_prob IS NULL OR (text_prob >= 0.0 AND text_prob <= 1.0)),
    flagged BOOLEAN NOT NULL,
    rule_severity VARCHAR(16) NOT NULL CHECK (rule_severity IN ('low', 'medium', 'high', 'critical')),
    skip_reason VARCHAR(32) NULL,
    CONSTRAINT uq_scores_decisions_event_run UNIQUE (event_id, run_id)
);

CREATE INDEX IF NOT EXISTS idx_scores_decisions_risk_score ON scores_decisions (risk_score);
CREATE INDEX IF NOT EXISTS idx_scores_decisions_path ON scores_decisions (path);
CREATE INDEX IF NOT EXISTS idx_scores_decisions_flagged ON scores_decisions (flagged);
CREATE INDEX IF NOT EXISTS idx_scores_decisions_rule_severity ON scores_decisions (rule_severity);

-- 6. attributions (SDD 6.2.3)
CREATE TABLE IF NOT EXISTS attributions (
    attr_id BIGSERIAL PRIMARY KEY,
    score_id BIGINT NOT NULL REFERENCES scores_decisions (score_id) ON DELETE CASCADE,
    feature_name VARCHAR(96) NOT NULL,
    feature_value VARCHAR(128) NULL,
    shap_value DOUBLE PRECISION NOT NULL,
    rank SMALLINT NOT NULL CHECK (rank >= 1)
);

CREATE INDEX IF NOT EXISTS idx_attributions_score_id ON attributions (score_id);

-- 7. explanations (SDD 6.2.5)
CREATE TABLE IF NOT EXISTS explanations (
    explanation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_type VARCHAR(12) NOT NULL CHECK (target_type IN ('event', 'incident')),
    target_id VARCHAR(64) NOT NULL,
    language CHAR(2) NOT NULL CHECK (language IN ('tr', 'en')),
    json_content JSONB NOT NULL,
    verification_status VARCHAR(16) NOT NULL CHECK (
        verification_status IN ('pending', 'verified', 'unverified', 'failed')
    ),
    model_version VARCHAR(64) NOT NULL,
    prompt_version VARCHAR(32) NOT NULL,
    latency_ms INTEGER NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_explanations_target_lang_model_prompt
        UNIQUE (target_type, target_id, language, model_version, prompt_version)
);

CREATE INDEX IF NOT EXISTS idx_explanations_target_id ON explanations (target_id);
CREATE INDEX IF NOT EXISTS idx_explanations_verification_status ON explanations (verification_status);

-- 8. knowledge_entries (SDD 6.2.6)
CREATE TABLE IF NOT EXISTS knowledge_entries (
    technique_id VARCHAR(16) PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    tactic VARCHAR(64) NOT NULL,
    description TEXT NOT NULL,
    attck_version VARCHAR(16) NOT NULL,
    vector_id INTEGER NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_knowledge_entries_tactic ON knowledge_entries (tactic);

-- 9. users (SDD 6.2.8)
CREATE TABLE IF NOT EXISTS users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(16) NOT NULL CHECK (role IN ('analyst', 'administrator')),
    lang_pref CHAR(2) NOT NULL DEFAULT 'en' CHECK (lang_pref IN ('tr', 'en')),
    error_verbosity VARCHAR(8) NOT NULL DEFAULT 'short' CHECK (error_verbosity IN ('short', 'long')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. feedback (SDD 6.2.7) — Append-only immutable analyst feedback
CREATE TABLE IF NOT EXISTS feedback (
    feedback_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_type VARCHAR(12) NOT NULL CHECK (target_type IN ('event', 'incident', 'explanation')),
    target_id VARCHAR(64) NOT NULL,
    user_id UUID NOT NULL REFERENCES users (user_id) ON DELETE RESTRICT,
    label VARCHAR(16) NOT NULL CHECK (label IN ('true_positive', 'false_positive', 'unsure')),
    helpful_flag BOOLEAN NULL,
    incorrect_evidence BOOLEAN NOT NULL DEFAULT FALSE,
    comment VARCHAR(1000) NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    supersedes_feedback_id UUID NULL REFERENCES feedback (feedback_id) ON DELETE RESTRICT,
    model_version VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_feedback_target_user_version UNIQUE (target_type, target_id, user_id, version)
);

CREATE INDEX IF NOT EXISTS idx_feedback_target_id ON feedback (target_id);
CREATE INDEX IF NOT EXISTS idx_feedback_version ON feedback (version);

-- 11. config_changes (SDD 6.2.10) — Immutable audit trail
CREATE TABLE IF NOT EXISTS config_changes (
    change_id BIGSERIAL PRIMARY KEY,
    config_key VARCHAR(64) NOT NULL,
    old_value VARCHAR(255) NULL,
    new_value VARCHAR(255) NOT NULL,
    user_id UUID NOT NULL REFERENCES users (user_id) ON DELETE RESTRICT,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_config_changes_config_key ON config_changes (config_key);
CREATE INDEX IF NOT EXISTS idx_config_changes_changed_at ON config_changes (changed_at);

-- 12. jobs (SDD 6.2.11)
CREATE TABLE IF NOT EXISTS jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_type VARCHAR(24) NOT NULL CHECK (
        job_type IN ('import', 'train', 'evaluate', 'explain_batch', 'report')
    ),
    status VARCHAR(16) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    progress_pct SMALLINT NOT NULL DEFAULT 0 CHECK (progress_pct >= 0 AND progress_pct <= 100),
    checkpoint_json JSONB NULL,
    summary_json JSONB NULL,
    error_msg TEXT NULL,
    user_id UUID NOT NULL REFERENCES users (user_id) ON DELETE RESTRICT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_job_type ON jobs (job_type);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status);

-- 13. reports (SDD 6.2.12)
CREATE TABLE IF NOT EXISTS reports (
    report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES model_runs (run_id) ON DELETE RESTRICT,
    scope_label VARCHAR(128) NOT NULL,
    model_version VARCHAR(64) NOT NULL,
    html_path VARCHAR(255) NOT NULL,
    pdf_path VARCHAR(255) NOT NULL,
    limitations_text TEXT NOT NULL,
    created_by UUID NOT NULL REFERENCES users (user_id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports (created_at);

-- 14. explanation_reviews (SDD 6.2.13)
CREATE TABLE IF NOT EXISTS explanation_reviews (
    review_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    explanation_id UUID NOT NULL REFERENCES explanations (explanation_id) ON DELETE CASCADE,
    reviewer_id UUID NOT NULL REFERENCES users (user_id) ON DELETE RESTRICT,
    sample_batch_id VARCHAR(64) NOT NULL,
    faithful_flag BOOLEAN NOT NULL,
    faithfulness_score SMALLINT NOT NULL CHECK (faithfulness_score BETWEEN 1 AND 5),
    rubric_json JSONB NOT NULL,
    notes TEXT NULL,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_explanation_reviews_sample_batch_id ON explanation_reviews (sample_batch_id);
CREATE INDEX IF NOT EXISTS idx_explanation_reviews_reviewed_at ON explanation_reviews (reviewed_at);

-- 15. system_config (SDD 6.2.14)
CREATE TABLE IF NOT EXISTS system_config (
    config_key VARCHAR(64) PRIMARY KEY,
    config_value VARCHAR(255) NOT NULL,
    updated_by UUID NULL REFERENCES users (user_id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Polymorphic target validation trigger (DR-3) for explanations and feedback
CREATE OR REPLACE FUNCTION trg_validate_polymorphic_target()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.target_type = 'event' THEN
        IF NOT EXISTS (SELECT 1 FROM events WHERE event_id = NEW.target_id) THEN
            RAISE EXCEPTION 'Invalid polymorphic target: event_id % does not exist', NEW.target_id;
        END IF;
    ELSIF NEW.target_type = 'incident' THEN
        IF NOT EXISTS (SELECT 1 FROM incidents WHERE incident_id::text = NEW.target_id) THEN
            RAISE EXCEPTION 'Invalid polymorphic target: incident_id % does not exist', NEW.target_id;
        END IF;
    ELSIF NEW.target_type = 'explanation' THEN
        IF NOT EXISTS (SELECT 1 FROM explanations WHERE explanation_id::text = NEW.target_id) THEN
            RAISE EXCEPTION 'Invalid polymorphic target: explanation_id % does not exist', NEW.target_id;
        END IF;
    ELSE
        RAISE EXCEPTION 'Unsupported target_type: %', NEW.target_type;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS validate_explanations_target ON explanations;
CREATE TRIGGER validate_explanations_target
    BEFORE INSERT OR UPDATE OF target_type, target_id ON explanations
    FOR EACH ROW
    EXECUTE FUNCTION trg_validate_polymorphic_target();

DROP TRIGGER IF EXISTS validate_feedback_target ON feedback;
CREATE TRIGGER validate_feedback_target
    BEFORE INSERT OR UPDATE OF target_type, target_id ON feedback
    FOR EACH ROW
    EXECUTE FUNCTION trg_validate_polymorphic_target();

-- View: v_latest_feedback (SDD Section 6 & Table 17)
-- Resolves the latest analyst verdict per (target_type, target_id, user_id) using highest version.
CREATE OR REPLACE VIEW v_latest_feedback AS
SELECT DISTINCT ON (target_type, target_id, user_id)
    feedback_id,
    target_type,
    target_id,
    user_id,
    label,
    helpful_flag,
    incorrect_evidence,
    comment,
    version,
    supersedes_feedback_id,
    model_version,
    created_at
FROM feedback
ORDER BY target_type, target_id, user_id, version DESC, created_at DESC;

-- Seed default runtime configuration (SRS 2.1.8, SDD 6.2.14)
INSERT INTO system_config (config_key, config_value, updated_by) VALUES
    ('routing_theta', '0.65', NULL),
    ('text_theta', '0.55', NULL),
    ('corr_window_min', '15', NULL),
    ('corr_max_events', '500', NULL),
    ('corr_max_duration_min', '60', NULL),
    ('attr_top_k', '10', NULL),
    ('attck_top_k', '5', NULL),
    ('page_size', '50', NULL),
    ('default_language', 'en', NULL),
    ('llm_model', 'foundation-sec-8b-instruct:q4_k_m', NULL),
    ('llm_retry_limit', '2', NULL)
ON CONFLICT (config_key) DO NOTHING;
