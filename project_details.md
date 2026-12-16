# Project Details — AI-Based Anomaly Detection and LLM-Assisted Incident Assessment for Cyber Security

> **Purpose of this file:** Single-source, AI-readable architectural, requirements, database, API, research, and repository-status reference for **SENG 491–492 Group 02**. Read this before modifying code, writing prompts, designing schemas, or planning sprints so you do not need to re-read the baseline PDFs.

---

## 1. Project Metadata & Team

- **Full Title:** AI-Based Anomaly Detection and LLM-Assisted Incident Assessment for Cyber Security: A Hybrid, Explainable Security Operations Framework
- **Institution:** Çankaya University, Software Engineering Department — SENG 491–492 Graduation Project (Group 02)
- **Advisor:** Asst. Prof. Dr. Ayşe Nurdan Saran
- **Baseline Documents:**
  - Software Requirements Specification (SRS): `SENG491_Group02_SRS` **v1.2** (27.11.2026) — IEEE Std 830-1998 / ISO/IEC/IEEE 29148
  - Software Design Description (SDD): `SENG491_Group02_SDD` **v1.4** (27.11.2026) — IEEE Std 1016-2009
  - Project Plan & Gantt Chart: **v1.2** (27.11.2026)
- **Total Planned Effort:** **906 Person-Hours** across 2 semesters:
  - **SENG 491 (Fall 2026–2027):** 386 h (15 weeks, W1–W15)
  - **SENG 492 (Spring 2026–2027):** 520 h (10 phases, P1–P10)

### Team Members & Ownership

| Member (Code) | GitHub | Primary Technical & Deliverable Ownership | Fall (491) | Spring (492) | Total |
| --- | --- | --- | --- | --- | --- |
| **Mert Bursalıoğlu** (`MB`) | `mertbrl` | ML Pipeline Lead (M1–M3), SDD Architecture & AIT-ADS Evaluation | 84 h | 139 h | 223 h |
| **Zeynep Nur Karabay** (`ZNK`) | `ZNurK` | SRS Lead, Literature Review, Figma UI/UX, React Dashboard (M9) & Usability | 122 h | 112 h | 234 h |
| **Yusuf Ali Mertyürek** (`YAM`) | `yusuf06p` | Coding Co-Lead (Dataset Audit, Skeleton, M4–M5, M6 LLM/RAG) & CAM-LDS Eval | 76 h | 145 h | 221 h |
| **Semih Utku Canverdi** (`SUC`) | `sutkucanverdi` | Coding Co-Lead (Skeleton, M4–M5, M6 LLM/RAG), Docker/PG Infra & Project Plan | 104 h | 124 h | 228 h |

### Project Links

- **Backend Repository:** `https://github.com/mertbrl/seng_491_team02_backend`
- **Frontend Repository:** `https://github.com/mertbrl/seng_491_team02_frontend`
- **Interactive UI Prototype (Figma):** `https://www.figma.com/make/dDHQtbVhxulbQG1WyqME6u/SOC-Triage-Platform?t=k7cxeK53A33KXWSz-20&fullscreen=1`
- **Demo Video (Google Drive):** `https://drive.google.com/file/d/1GYSi0QWhhhisfX8Oacy4YYIKE8rinF-o/view?usp=sharing`

---

## 2. AI Assistant Guardrails (Non-Negotiable Rules)

Any AI coding or research assistant working on this project **must** enforce these invariants:

1. **100% On-Premises / Local Only (KVKK Law No. 6698, SR-5):** No outbound network calls to cloud LLM APIs or third-party services at runtime. Only open datasets, open-source software, and open-weight models are used.
2. **LLM Explains, Never Decides (FR-2.5.8, SR-1):** `Foundation-Sec-8B-Instruct` is used **as released without fine-tuning**. It has **zero tools** and **zero action authority** (no blocking, isolation, or ticketing). It never decides whether an event is malicious and never determines triage sort order (`rule_severity` drives sorting; `llm_severity` is strictly advisory).
3. **Untrusted Log Substrate (SR-1, SR-2, FR-2.5.9):** Raw log/alert text may contain prompt-injection or script-injection payloads. Always wrap raw log text in explicit untrusted-data delimiters inside LLM prompts, and HTML-escape all raw log strings before rendering in React.
4. **Isolated LLM Worker & Least-Privilege DB Role (SR-6, DR-2):** Module M6 must run in a separate OS process/container and connect to PostgreSQL exclusively with `role_llm_writer`, which has write privileges **only** on `explanations` (zero write access to `system_config`, `config_changes`, `users`, `feedback`, `scores_decisions`, or `incidents`).
5. **Leakage-Free Data Splits & Features (FR-2.1.6, DR-3):** Never randomly split AIT-ADS. Partition strictly by `scenario_id` (Leave-One-Scenario-Out CV) enforced at the DB level via `scenario_splits`. Exclude `host`, IP addresses, and absolute timestamps (`ts_utc`) from ML numeric features. Never use CAM-LDS for training, calibration, or threshold selection (`ood` split only).
6. **Human-in-the-Loop Thresholds (FR-1.3.5):** Never auto-update routing threshold `θ` (or `θ_t`) from analyst feedback. Thresholds and config parameters are mutated solely by Administrators via `PUT /admin/config` with atomic audit entries in `config_changes`.
7. **PostgreSQL 15+ Target (SI-5, DR-2):** Production/target DBMS is **PostgreSQL 15+ exclusively** (JSONB, UUID, BIGSERIAL, TIMESTAMPTZ, views, roles). SQLite in the current `main` branch is only a temporary SENG 491 running-skeleton placeholder.
8. **Git Discipline (`CONTRIBUTING.md`):** Never push unfinished changes directly to `main`. Use lowercase hyphenated branches (`feature/<name>-<topic>`, `fix/<name>-<issue>`, `docs/<topic>`, `chore/<task>`) and open PRs into `main`.

---

## 3. System Overview, Scope & Priorities

### What the System Does
An explainable SOC alert-triage pipeline and analyst web dashboard sitting alongside SIEM/IDS logs:
1. **Ingests & normalizes** Wazuh, Suricata (parsed from nested Wazuh records), and AMiner JSONL alerts from local read-only datasets into a common schema.
2. **Scores** every event with a calibrated tabular classifier (`LightGBM` default or `XGBoost`) → `risk_score ∈ [0, 1]`.
3. **Dual-path routing at calibrated threshold `θ`:**
   - **ML Path (`risk_score ≥ θ`):** Flagged as malicious; computes exact top-k (`k=10`) **TreeSHAP** attributions (raw log-odds prior to calibration).
   - **NLP Recovery Path (`risk_score < θ`):** Deduplicates alert text in-batch and runs pre-trained **ELECTRA** (`text_prob`). If `text_prob ≥ θ_t`, flags the event as a recovered NLP attack so threats hidden in text are not dismissed on numeric features alone.
4. **Correlates** flagged events from both paths by `host` and configurable time window (default 15 min, capped in event count and duration) into `incidents`, measuring alert reduction.
5. **Generates grounded LLM explanations** asynchronously using a local quantized `Foundation-Sec-8B-Instruct` grounded with top-k (`k=5`) **MITRE ATT&CK Enterprise** entries from a local FAISS/Chroma vector store, validated against a fixed Pydantic JSON schema and checked against source evidence. Each language (`tr` or `en`) is generated on demand in a single-language call.
6. **Presents** results in a 9-screen React 18 dashboard with drill-down, versioned analyst feedback, RBAC, and HTML/PDF evaluation reports.

### Explicit Non-Goals (Out of Scope)
- Does **not** replace Wazuh, Suricata, or a SIEM, and does **not** collect live sensor traffic.
- Does **not** execute automated SOAR actions (blocking, isolation, ticketing).
- Does **not** fine-tune the LLM or call external/paid APIs.
- Makes **no claim of production readiness** on real SOC traffic (both benchmark datasets are synthetic).

### Scope Apportioning: Minimum (`M`) vs. Extension (`E`) (SRS §2.6)
- **Minimum Scope (`M`):** AIT-ADS preprocessing with derived labels; one tabular classification model + calibrated `θ` routing to TreeSHAP or ELECTRA (with TF-IDF + classical baseline comparison); single-language on-demand TR/EN local LLM explanation with JSON schema & evidence-consistency check; core React alert list + detail explanation UI; core evaluation metrics + manual faithfulness sample export/import.
- **Extension Scope (`E`):** CAM-LDS OOD transfer & ATT&CK mapping accuracy; host+time-window alert correlation (`incidents`); analyst versioned feedback loop + summary; JWT RBAC (Analyst vs. Administrator); ATT&CK view & Routing/Metrics view; ablation studies & prompt-injection test suite; async LLM job queue; Isolation Forest unsupervised baseline; Turkish language check + multilingual fallback model (`FR-2.5.12`); automated HTML/PDF performance report generation.

---

## 4. Datasets, Research Questions & Evaluation Plan

### Benchmark Datasets
- **AIT-ADS (Primary Benchmark):** ~2.66M alerts across 8 multi-step attack scenarios (Wazuh, Suricata nested inside Wazuh records, AMiner JSONL) with simulated normal user traffic. Binary `derived_label` (`0=benign`, `1=attack`) is derived from documented attack-phase intervals (`attack_phase` stored for phase-level recall). Evaluated via **Leave-One-Scenario-Out Cross-Validation (LOSO-CV)** — repeated runs where each scenario belongs strictly to one of `train`, `val`, or `test`.
- **CAM-LDS (OOD Exploratory Transfer Benchmark):** ~214 MB filtered cyber attack manifestations (excluding 182 GB raw PCAPs) containing **no benign traffic** and mapped to ground-truth MITRE ATT&CK technique IDs (`ground_truth_technique`). Assigned strictly to the `ood` split; **never** used for training, calibration, or threshold selection. Used solely for exploratory recall and top-k / tactic-level ATT&CK mapping accuracy.

### Research Questions (RQ1–RQ4)

| RQ | Focus | Modules | Measured Outputs & Baselines |
| --- | --- | --- | --- |
| **RQ1** | **Dual-Path Detection:** Does LightGBM + ELECTRA text recovery reduce missed attacks vs. ML-only or LLM-only? | M1, M2, M3, M4, M7 | AIT-ADS LOSO-CV + CAM-LDS transfer: Precision, Recall, F1, PR-AUC, ROC-AUC, FPR, Per-Class/Phase Recall, NLP-recovered attack count, per-path latency vs. `rule_level` threshold, `rule_id`-only, TF-IDF + classical classifier, Isolation Forest, ML-only, and stratified LLM-only baselines. |
| **RQ2** | **Alert-Fatigue Reduction:** How much analyst volume does host+time-window correlation eliminate without losing attack visibility? | M5, M7 | Raw flagged alerts vs. correlated incidents, alert-reduction ratio, and attack-phase coverage on AIT-ADS. |
| **RQ3** | **Grounded Faithfulness & Bilingual Utility:** Does TreeSHAP/ELECTRA + ATT&CK RAG grounding improve faithfulness and TR/EN usability? | M3, M6, M7, M9 | SHAP-grounded vs. standalone LLM: automated evidence-consistency pass rate, CAM-LDS ATT&CK accuracy, manual rubric scoring (`explanation_reviews`, 1–5 scale), and usability testing (`SUS ≥ 68`). |
| **RQ4** | **Adversarial Robustness:** How resilient is schema-constrained, delimited local LLM summarization to log-substrate prompt injection? | M6, M7 | Adversarial log-injection test suite (URLs, user agents, command lines): schema-compliance rate and injection-suppression rate. |

### Key Safeguards & Fallback Rule
- `content_hash` includes `source_record_id` so bursts of identical-timestamp alerts are not collapsed.
- Measure actual class distribution before applying class weights (or optional SMOTE on `train` split only).
- **Negative Finding Clause (SRS §2.5 / FR-2.2.4):** If pre-trained ELECTRA adds no value over a classical `TF-IDF + classical classifier` baseline, the classical text baseline replaces it and the negative finding is reported transparently.

---

## 5. Deployment Architecture (4-Node Single-Host Docker Compose)

- **Target Host Budget:** **16 GB RAM minimum / 32 GB recommended**, **≥ 50 GB free SSD**.
- **Supported Hosts:** Windows 10/11 (x86-64, Docker Desktop + WSL 2), macOS 13+ (Docker Desktop + **native host Ollama** for Apple Silicon Metal GPU, since macOS Docker containers cannot access GPU), Linux (x86-64, Docker Engine, secondary target).
- **Networking:** All inter-service traffic stays inside a private Docker bridge network. Read-only dataset volumes mounted into Application Server.

| Node | Component & Stack | Resource Share / Notes |
| --- | --- | --- |
| **2.1 Client Workstation** | Desktop Browser (Chrome 120+, Firefox 120+, Edge 120+), **React 18 SPA (M9)**, Recharts / D3 | ≥ 4 GB RAM, 1280×800 min (1920×1080 rec). Mobile not required. |
| **2.2 Application Server** | **Python 3.11**, **FastAPI 0.1xx**, **Pydantic 2.x**, **LightGBM 4.x** / **XGBoost**, **scikit-learn**, `imbalanced-learn`, **SHAP 0.4x**, **PyTorch 2.x**, **Transformers 4.x** (pre-trained ELECTRA), **LangChain/LlamaIndex + FAISS/Chroma + sentence-transformers** (ATT&CK vector store), **MLflow 2.x** | 8-core CPU, ~3–4 GB RAM (chunked I/O). Optional NVIDIA CUDA GPU (≥ 8 GB VRAM) for ELECTRA; automatic CPU fallback (`PO-2`). |
| **2.3 Isolated M6 Worker & LLM Runtime** | Separate OS process/container (`M6`) + **Ollama or llama.cpp** HTTP server on **TCP 11434** | **4-bit quantized `Foundation-Sec-8B-Instruct`** (~5–6 GB weights, 4K context, Apache 2.0). Config-swappable (`MR-2`) to `Foundation-Sec-1.1-8B-Instruct` (64K context, Q4_K_M ~4.92 GB; verify license on model card before adoption) + optional multilingual fallback (`FR-2.5.12`). ≥ 8 GB VRAM (GPU) or ~6–7 GB host RAM (CPU). |
| **2.4 Database Server** | **PostgreSQL 15+ exclusively** on **TCP 5432** | ~1–2 GB RAM (4 GB on 32 GB hosts); 15 tables + `v_latest_feedback` view + 4 least-privilege DB roles. |

---

## 6. Core Software Modules (M1–M9)

| Module | Name | Responsibilities & Low-Level Behavior |
| --- | --- | --- |
| **M1** | **Data Ingestion & Preprocessing** | Chunked JSONL streaming from read-only AIT-ADS/CAM-LDS paths; per-record Pydantic validation (logs invalid rows to `jobs.summary_json` without aborting batch); UTC ISO 8601 normalization; nested Suricata parsing from Wazuh; SHA-256 `content_hash` over canonical payload + `source_record_id` for idempotency; derived binary labels + `attack_phase` / `ground_truth_technique`; leakage-free `scenario_splits` assignment; deterministic versioned `numeric_features` (no host/IP/absolute-time leakage). |
| **M2** | **Risk Scoring & Threshold Router** | Trains/calibrates tabular classifier (`lightgbm` default, `xgboost` option) on `train`/`val` splits with class weights (optional SMOTE on `train` only) + `isoforest` unsupervised baseline; verifies zero scenario overlap (aborts if `FR-2.1.6` fails); computes calibrated `risk_score ∈ [0, 1]`; routes `score ≥ θ` → M3, `score < θ` → M4; checkpoints progress to `jobs` (`AR-2`). |
| **M3** | **ML Detection & TreeSHAP** | Flags events with `risk_score ≥ θ` as malicious (`path='ML'`) and computes exact top-k (default `k=10`) **TreeSHAP** attributions explaining **raw log-odds prior to calibration**, persisted to `attributions`. |
| **M4** | **NLP Analysis Path (ELECTRA)** | Processes events with `risk_score < θ`; if `text_fields` is empty, skips and records `skip_reason='no_text'`; deduplicates identical alert text within batch (`PR-5`/`PR-6`); runs pre-trained **ELECTRA** (benchmarked against TF-IDF + classical classifier); if `text_prob ≥ θ_t`, flags as recovered NLP attack (`path='NLP'`) and forwards to M5/M6. Persists decisions under composite `UQ(event_id, run_id)`. |
| **M5** | **Alert Correlation** | Fetches flagged events from M3/M4 sorted by `(host, ts_utc)`; groups same-host events within configurable window (default 15 min) up to configurable max duration & event cap; links each flagged event to exactly one `incident_id`; assigns deterministic `rule_severity` (`low`/`medium`/`high`/`critical`); computes aggregate metadata and batch alert-reduction ratio. |
| **M6** | **RAG-Grounded Local LLM Assessment** | Dequeues flagged event/incident; retrieves top-k (default `k=5`) MITRE ATT&CK entries from local FAISS/Chroma; builds deterministic prompt with structured evidence (TreeSHAP or ELECTRA + rule histogram + top-k representative alerts for 4K context limit) and raw logs inside untrusted-data delimiters; calls local Ollama/llama.cpp (`temperature=0`, JSON-schema constrained, `language='en'` or `'tr'` single-language on-demand); validates Pydantic schema + automated evidence-consistency check (cited `evidence[]` IDs exist, feature names/directions match TreeSHAP, technique IDs exist in `knowledge_entries`); retries ≤ 2 times before storing `unverified`/`failed`; optional Turkish fallback (`FR-2.5.12`); writes solely to `explanations` via `role_llm_writer`. |
| **M7** | **Evaluation & Reporting** | Runs held-out AIT-ADS LOSO-CV, CAM-LDS OOD transfer & ATT&CK mapping accuracy, pipeline ablations (ML-only, LLM-only, Isolation Forest, TF-IDF, toggling routing/ELECTRA/SHAP/RAG/correlation), prompt-injection robustness suite, manual faithfulness sample export/import (`explanation_reviews`), MLflow logging, and HTML/PDF report generation with explicit limitations statement (`reports`). |
| **M8** | **FastAPI REST Service & RBAC** | Exposes JSON REST API; authenticates via username/password + salted bcrypt/argon2 (`SR-4`) and Bearer JWT (30-min inactivity expiry); enforces Analyst vs. Administrator RBAC (`FR-2.7.2`); validates config bounds (`FR-2.7.3`) and writes atomic `config_changes` audit rows (`FR-2.7.4`); dispatches background jobs (`jobs`) and async LLM queue. |
| **M9** | **React Analyst Dashboard** | React 18 SPA + Recharts/D3 rendering 9 screens; RBAC-filtered sidebar (Admin hidden for Analysts); HTML-escaped log text (`SR-2`); TR/EN explanation toggle without re-fetching evidence; immediate rendering of scores/evidence even when LLM is offline (`AR-3`) with polling for `pending` explanations/jobs; versioned analyst feedback edits. |

---

## 7. PostgreSQL 15+ Database Schema (15 Tables, 1 View, 4 Roles)

### Tables (`SDD §6.2`)

1. **`events`**: `event_id` (VARCHAR 64 PK), `source_record_id` (VARCHAR 64), `content_hash` (CHAR 64 UQ), `dataset` (VARCHAR 16 FK*), `scenario_id` (VARCHAR 32 FK* IDX), `ts_utc` (TIMESTAMPTZ IDX), `host` (VARCHAR 128 IDX), `source_tool` (VARCHAR 24: `'wazuh'|'suricata'|'aminer'`), `rule_id` (VARCHAR 64 NULL), `rule_description` (TEXT NULL), `text_fields` (TEXT NULL), `numeric_features` (JSONB), `derived_label` (SMALLINT NULL), `attack_phase` (VARCHAR 48 IDX NULL), `ground_truth_technique` (VARCHAR 32 IDX NULL), `incident_id` (UUID FK NULL → `incidents`). Composite FK `(dataset, scenario_id)` → `scenario_splits`.
2. **`scores_decisions`**: `score_id` (BIGSERIAL PK), `event_id` (VARCHAR 64 FK UQ*), `run_id` (UUID FK UQ* → `model_runs`), `text_run_id` (UUID FK NULL → `model_runs`), `risk_score` (DOUBLE PREC. IDX), `threshold_used` (DOUBLE PREC.), `path` (VARCHAR 8 IDX: `'ML'|'NLP'`), `text_prob` (DOUBLE PREC. NULL), `flagged` (BOOLEAN IDX), `rule_severity` (VARCHAR 16 IDX), `skip_reason` (VARCHAR 32 NULL). Composite `UQ(event_id, run_id)`.
3. **`attributions`**: `attr_id` (BIGSERIAL PK), `score_id` (BIGINT FK → `scores_decisions`), `feature_name` (VARCHAR 96), `feature_value` (VARCHAR 128 NULL), `shap_value` (DOUBLE PREC., raw log-odds), `rank` (SMALLINT `1..k`).
4. **`incidents`**: `incident_id` (UUID PK), `start_ts` (TIMESTAMPTZ IDX), `end_ts` (TIMESTAMPTZ, capped), `hosts` (JSONB), `source_tools` (JSONB), `event_count` (INTEGER), `max_score` (DOUBLE PREC. IDX), `paths_involved` (VARCHAR 16: `'ML'|'NLP'|'ML+NLP'`), `rule_severity` (VARCHAR 16 IDX, drives sorting), `llm_severity` (VARCHAR 16 NULL, advisory).
5. **`explanations`**: `explanation_id` (UUID PK), `target_type` (VARCHAR 12 CHECK `'event'|'incident'`), `target_id` (VARCHAR 64 IDX, trigger/app validated), `language` (CHAR 2: `'tr'|'en'`), `json_content` (JSONB), `verification_status` (VARCHAR 16 IDX: `'pending'|'verified'|'unverified'|'failed'`), `model_version` (VARCHAR 64), `prompt_version` (VARCHAR 32), `latency_ms` (INTEGER NULL), `created_at` (TIMESTAMPTZ). At most one per `(target, language, model_version, prompt_version)`.
6. **`knowledge_entries`**: `technique_id` (VARCHAR 16 PK, e.g. `'T1110'`), `name` (VARCHAR 128), `tactic` (VARCHAR 64 IDX), `description` (TEXT), `attck_version` (VARCHAR 16), `vector_id` (INTEGER UQ NULL).
7. **`feedback`** (Append-Only): `feedback_id` (UUID PK), `target_type` (VARCHAR 12 CHECK `'event'|'incident'|'explanation'`), `target_id` (VARCHAR 64 IDX), `user_id` (UUID FK → `users`), `label` (VARCHAR 16: `'true_positive'|'false_positive'|'unsure'`), `helpful_flag` (BOOLEAN NULL), `incorrect_evidence` (BOOLEAN), `comment` (VARCHAR 1000 NULL), `version` (INTEGER IDX, starts at 1), `supersedes_feedback_id` (UUID FK NULL self-ref), `model_version` (VARCHAR 64), `created_at` (TIMESTAMPTZ).
8. **`users`**: `user_id` (UUID PK), `username` (VARCHAR 64 UQ), `password_hash` (VARCHAR 255, salted bcrypt/argon2), `role` (VARCHAR 16 CHECK `'analyst'|'administrator'`), `lang_pref` (CHAR 2 `'tr'|'en'`), `error_verbosity` (VARCHAR 8 `'short'|'long'`), `created_at` (TIMESTAMPTZ).
9. **`model_runs`**: `run_id` (UUID PK), `model_type` (VARCHAR 32: `'lightgbm'|'xgboost'|'electra'|'tfidf'|'isoforest'|'rule_level'|'rule_id'`), `config_json` (JSONB), `random_seed` (INTEGER), `threshold_theta` (DOUBLE PREC. NULL), `metrics_json` (JSONB NULL), `mlflow_uri` (VARCHAR 255 NULL), `created_at` (TIMESTAMPTZ).
10. **`config_changes`** (Immutable Audit): `change_id` (BIGSERIAL PK), `config_key` (VARCHAR 64 IDX), `old_value` (VARCHAR 255 NULL), `new_value` (VARCHAR 255), `user_id` (UUID FK → `users`), `changed_at` (TIMESTAMPTZ IDX). Never deleted (`DR-5`).
11. **`jobs`**: `job_id` (UUID PK), `job_type` (VARCHAR 24 IDX: `'import'|'train'|'evaluate'|'explain_batch'|'report'`), `status` (VARCHAR 16 IDX: `'queued'|'running'|'completed'|'failed'`), `progress_pct` (SMALLINT), `checkpoint_json` (JSONB NULL), `summary_json` (JSONB NULL), `error_msg` (TEXT NULL), `user_id` (UUID FK → `users`), `started_at` (TIMESTAMPTZ), `finished_at` (TIMESTAMPTZ NULL).
12. **`reports`**: `report_id` (UUID PK), `run_id` (UUID FK → `model_runs`), `scope_label` (VARCHAR 128), `model_version` (VARCHAR 64), `html_path` (VARCHAR 255), `pdf_path` (VARCHAR 255), `limitations_text` (TEXT), `created_by` (UUID FK → `users`), `created_at` (TIMESTAMPTZ IDX).
13. **`explanation_reviews`**: `review_id` (UUID PK), `explanation_id` (UUID FK → `explanations`), `reviewer_id` (UUID FK → `users`), `sample_batch_id` (VARCHAR 64 IDX), `faithful_flag` (BOOLEAN), `faithfulness_score` (SMALLINT `1..5`), `rubric_json` (JSONB), `notes` (TEXT NULL), `reviewed_at` (TIMESTAMPTZ IDX).
14. **`system_config`**: `config_key` (VARCHAR 64 PK), `config_value` (VARCHAR 255), `updated_by` (UUID FK → `users`), `updated_at` (TIMESTAMPTZ).
15. **`scenario_splits`**: `dataset` (VARCHAR 16 PK* `'ait_ads'|'cam_lds'`), `scenario_id` (VARCHAR 32 PK*), `split` (VARCHAR 12 IDX CHECK `'train'|'val'|'test'|'ood'`). Enforces 1 split per `(dataset, scenario_id)` at DB level (`DR-3`).

- **SQL View `v_latest_feedback`:** Resolves the latest analyst verdict per target via `MAX(version)` so Analysts only need `INSERT` privileges on `feedback` (no `UPDATE` required).

### PostgreSQL Privilege Separation (`SR-6`, `DR-2`)

| DB Role | Used By | SELECT | INSERT / UPDATE | Restrictions |
| --- | --- | --- | --- | --- |
| `role_analyst_ro` | M8 (Analyst JWT) | Operational tables + `v_latest_feedback` (own row) | `feedback` (`INSERT` only); own `users.lang_pref` & `error_verbosity` | Cannot write scores, incidents, models, config, or other users. |
| `role_pipeline_rw` | M1–M5, M7 workers | All 15 tables + `v_latest_feedback` | `scenario_splits`, `events`, `scores_decisions`, `attributions`, `incidents`, `model_runs`, `jobs`, `reports`, `explanation_reviews` | No write access to `users`, `system_config`, `config_changes`. |
| `role_llm_writer` | Isolated M6 worker | `events`, `scores_decisions`, `attributions`, `incidents`, `knowledge_entries` | `explanations` **ONLY** (`INSERT` / status `UPDATE`) | Strictly isolated (`SR-6`); zero write access elsewhere. |
| `role_admin_rw` | M8 (Admin JWT) | All 15 tables + views | `users`, `system_config`, `config_changes` (`INSERT` only), `jobs`, `reports`, `model_runs`, `knowledge_entries`, `explanation_reviews` | `DELETE` revoked on `config_changes` and `feedback`. |

---

## 8. REST API Contract & LLM JSON Schema

### Target REST Endpoints (SRS §3.1.4 / SDD §4.8)

| Endpoint | Methods | Role | Purpose |
| --- | --- | --- | --- |
| `/auth/login`, `/auth/logout` | `POST` | Public / Signed-in | Authenticate and manage Bearer JWT (30-min inactivity expiry). |
| `/alerts` | `GET` | Analyst, Admin | Paginated, sortable, filterable flagged events (50/page default). |
| `/alerts/{id}` | `GET` | Analyst, Admin | Event fields, score, route, TreeSHAP or ELECTRA evidence, feedback, explanation status. |
| `/incidents`, `/incidents/{id}` | `GET` | Analyst, Admin | Correlated incident list (sorted by `rule_severity`) & detail with alert timeline. |
| `/explanations/{id}?lang=tr\|en` | `GET` | Analyst, Admin | Single-language explanation JSON or `pending`/`failed`/`unverified`; unstored language queues generation. |
| `/feedback` | `POST` | Analyst, Admin | Submit/edit versioned verdict (`true_positive`, `false_positive`, `unsure`), comment (≤1000 chars), `helpful_flag`, `incorrect_evidence`. |
| `/users/me/preferences` | `PATCH` | Analyst, Admin | Update user's `lang_pref` (`tr`/`en`) and `error_verbosity` (`short`/`long`). |
| `/reports` | `GET`, `POST` | `GET`: Both; `POST`: **Admin** | List/download HTML/PDF performance reports; `POST` generates report (`FR-2.7.2`). |
| `/admin/import`, `/admin/train`, `/admin/evaluate` | `POST` | Admin | Trigger async M1/M2/M7 background jobs. |
| `/admin/jobs`, `/admin/jobs/{id}` | `GET` | Admin | Poll job status, progress %, checkpoints, and import/run summaries. |
| `/admin/config` | `GET`, `PUT` | Admin | Read/update validated config (`θ`, `θ_t`, window, top-k, LLM model, retries, etc.) with `config_changes` audit. **Sole canonical config/threshold mutation route.** |
| `/admin/users` | `GET`, `POST`, `PATCH` | Admin | Manage user accounts and roles. |
| `/admin/feedback-summary` | `GET` | Admin | Aggregated TP/FP/Unsure counts & precision estimate at active `θ`. |
| `/admin/faithfulness/export`, `/admin/faithfulness/import` | `GET`, `POST` | Admin | Export random explanation sample / import manual rubric labels into `explanation_reviews`. |

### Validated LLM Output Schema (`explanations.json_content`, SRS §3.1.3)

```json
{
  "incident_id": "string",
  "what_happened": "string",
  "evidence": ["string (must cite an input evidence reference ID)"],
  "why_flagged": "string (feature names and directions must match TreeSHAP/ELECTRA)",
  "recommended_steps": ["string (advisory text only; zero executable tool calls)"],
  "attack_techniques": [
    { "id": "T1110", "name": "Brute Force", "rationale": "string" }
  ],
  "severity": "low | medium | high | critical",
  "language": "tr | en",
  "verification_status": "verified | unverified | pending | failed"
}
```

---

## 9. Frontend UI (React 18 — 9 Screens, SDD §3)

- **Global UX Rules:** All interface labels in English; TR/EN switch applies to LLM explanations only (`FR-1.2.5`). Any flagged alert reachable from start page within **3 clicks**. Planned usability target: **SUS ≥ 68**; new analyst locates evidence & recommended steps within **3 minutes** after 10-min intro. All raw log text HTML-escaped (`SR-2`).

| # | Screen | Route | Access | Key Elements |
| --- | --- | --- | --- | --- |
| 1 | **Login** | `/login` | Public | Username/password form; generic `"Invalid credentials"` error; 30-min JWT expiry. |
| 2 | **Alerts List** | `/alerts` | Analyst, Admin | Filter bar (time, source, ML/NLP path, severity, review status, score `[0..1]`, host/rule search); sortable grid; 50/page + active `θ` display. |
| 3 | **Incidents List** | `/incidents` | Analyst, Admin | KPI cards (Raw Flagged Alerts, Correlated Incidents, Alert Reduction %); table sorted by `rule_severity`. |
| 4 | **Alert / Incident Detail** | `/incidents/:id` | Analyst, Admin | Split pane: Left = top-10 TreeSHAP log-odds bar chart (ML) or ELECTRA prob + escaped text (NLP) + grouped alert timeline; Right = 4-block LLM card, TR/EN toggle, `Verified`/`Unverified`/`Pending`/`Failed` badge, editable versioned feedback controls. |
| 5 | **Routing & Metrics** | `/routing-metrics` | Analyst, Admin | Active `θ`, ML path share %, NLP recovered count, evidence-check pass rate, stacked routing split bar, evaluation table (Prec, Rec, F1, PR-AUC, ROC-AUC, Per-Class/Phase Rec, FPR, Latency). |
| 6 | **ATT&CK Technique View** | `/attck-view` | Analyst, Admin | Enterprise tactic columns, clickable technique cards with incident counts, local `knowledge_entries` drawer. |
| 7 | **Administration** | `/admin` | **Admin Only** (hidden for Analysts) | Tabs: Data & Training, Threshold & Config (Proposed `θ` Accept/Override + bounds-checked SRS §2.1.8 config), Feedback & Faithfulness (`Export`/`Import`), Users & Roles; live Jobs & `config_changes` audit panel. |
| 8 | **Reports** | `/reports` | Both (`Generate` Admin only) | Performance reports list with HTML/PDF download links and limitations statement. |
| 9 | **User Settings** | `/settings` | Analyst, Admin | Persisted default explanation language (`tr`/`en`) and error-detail verbosity (`short`/`long`). |

---

## 10. Non-Functional Requirements Targets (SRS §3.3–3.6)

| Category | ID | Target / Constraint |
| --- | --- | --- |
| **Capacity** | `PR-1`–`PR-3` | ~2.66M AIT-ADS alerts via chunked streaming; ≥ 5 concurrent sessions; ≥ 100k flagged events & 10k incidents within latency SLAs. |
| **Throughput** | `PR-4`–`PR-6` | Tabular scoring ≥ 1,000 events/s (CPU); ELECTRA deduplicated ≥ 50 unique texts/s (GPU) / ≥ 5/s (CPU); full test split (no LLM) ≤ 60 min. |
| **Latency** | `PR-7`–`PR-10` | Async single-language LLM: 95% ≤ 60 s (GPU) / ≤ 300 s (CPU). API: 95% list ≤ 2 s, detail (stored exp.) ≤ 3 s, other non-LLM ≤ 500 ms. Log per-path & LLM latency (`latency_ms`). |
| **Data** | `DR-1`–`DR-5` | Separate DB roles; strict FKs & `scenario_splits`; SHA-256 `content_hash` + `source_record_id`; read-only raw datasets; immutable `config_changes` & `feedback`. |
| **Reliability** | `RR-1`–`RR-3` | Non-LLM stages reproducible within `≤ 0.001` metric diff (fixed seed); LLM `temperature=0`; per-record schema validation (no batch abort); pytest CI with **≥ 70% line coverage** on core modules. |
| **Availability** | `AR-1`–`AR-3` | ≥ 95% demo/eval uptime; checkpointed restartable jobs; dashboard remains usable for scores/evidence/feedback when LLM service is offline. |
| **Security** | `SR-1`–`SR-6` | Delimited untrusted logs, zero LLM tools; HTML-escaped React rendering; Pydantic + evidence check; salted bcrypt/argon2 & 30-min JWT; local-only data (KVKK); isolated M6 `role_llm_writer`. |
| **Maintainability & Portability** | `MR-1`–`MR-3`, `PO-1`–`PO-3` | Decoupled M1–M9; config-swappable LLM/embedding/text models; pinned deps + GitHub Actions CI; Docker Compose (Win/macOS/Linux) with automatic CPU fallback. |

---

## 11. Current Repository Status (Backend & Frontend) & Known Gaps

Both repositories are cloned locally under `c:\Users\MertPC\workspace\seng_491\`:
- **Backend:** `seng_491_team02_backend/` (`https://github.com/mertbrl/seng_491_team02_backend`)
- **Frontend:** `seng_491_team02_frontend/` (`https://github.com/mertbrl/seng_491_team02_frontend`)

### 11.1 Backend (`seng_491_team02_backend/`, `main` + Step 0 Infra)

#### Current Files (`main`)
- `docker-compose.yml`: PostgreSQL 15 (`postgres:15-alpine`, healthcheck, `./db/init` mounted) + FastAPI `backend` service on private `soc_internal` network.
- `db/init/01_schema.sql`: Complete SDD v1.4 §6.2 PostgreSQL 15+ schema (all 15 normalized tables, polymorphic target triggers, `v_latest_feedback` view, default `system_config` seeds).
- `db/init/02_roles.sql`: All 4 least-privilege PostgreSQL roles (`role_analyst_ro`, `role_pipeline_rw`, `role_llm_writer`, `role_admin_rw`) + `REVOKE DELETE` on `config_changes` and `feedback`.
- `backend/main.py`: FastAPI running skeleton (currently persisting to SQLite until M1–M8 DB layer migrates to `psycopg`).
- `backend/requirements.txt`: `fastapi==0.115.6`, `uvicorn==0.34.0`, `pydantic==2.10.4` (`>=2.12,<3` for Python 3.14+), `bcrypt==4.2.1`, `psycopg[binary]==3.2.6`, `pytest==8.3.4`, `httpx==0.28.1`, `python-dotenv==1.0.1`.
- `backend/Dockerfile`: `python:3.11-slim`, runs `uvicorn main:app --host 0.0.0.0 --port 8000`.
- `backend/.env.example`: `DATABASE_URL`, `DATABASE_PATH`, `JWT_SECRET`, `CORS_ORIGINS`, `DEMO_ADMIN_PASSWORD`, `DEMO_ANALYST_PASSWORD`.
- `backend/tests/test_skeleton.py` & `backend/tests/test_schema_sql.py`: 8 passing pytest tests covering health, auth, alert ingest/feedback, RBAC on `POST /reports`, `PATCH /users/me/preferences`, default `window_minutes=15`, faithfulness export/import, and SQL schema/role contracts.
- `API_ALIGNMENT.md`, `CONTRIBUTING.md`, `README.md`, `project_details.md`.

#### Implemented & Aligned in Skeleton (`main.py`)
- Dual route mounting: root paths (`/alerts`, `/incidents`, ...) and `/api/v1/*` aliases; `/health` unversioned.
- Seeded demo accounts (`admin` / `admin123`, `analyst` / `analyst123`) hashed with salted `bcrypt` (`verify_password` also accepts legacy `pbkdf2_sha256`), generic `"Invalid credentials"` error on login failure, custom HS256 JWT + 30-min inactivity expiry.
- SDD/SRS-aligned endpoints & RBAC: `PATCH /users/me/preferences` (`short`/`long` verbosity, `PUT` kept as alias), `POST /reports` restricted to Administrator (`FR-2.7.2`), default `window_minutes=15`, `GET /admin/faithfulness/export` & `POST /admin/faithfulness/import` (`/samples` and `/reviews` kept as aliases), `/feedback` returning both `label` and `review_status`.

#### Remaining Backend Gaps (Step 1+ Roadmap)

| Area | Current State | Target SRS v1.2 / SDD v1.4 |
| --- | --- | --- |
| **Runtime DB Driver** | `main.py` still executes against SQLite (`skeleton.db`); PostgreSQL 15+ schema/roles live in `db/init/` + `docker-compose.yml` | Wire `main.py` & workers to PostgreSQL 15+ (`psycopg`) using the 4 DB roles (`SR-6`, `DR-2`) |
| **Feedback Edit Route** | `PUT /feedback/{feedback_id}` | SDD §3.4/SRS §3.1.4 specifies `POST /feedback` creating new version |
| **Core Modules (M1–M7)** | Standalone M1 (`backend/ml/m1_preprocess.py`) + M2/M3 LightGBM LOSO-CV baseline (`backend/ml/m2_train_lgbm.py`) implemented; M4–M7 & API job wiring still pending | Full M1–M9 integrated pipeline via FastAPI background jobs + isolated M6 Ollama worker |

#### M1 + M2 LightGBM Baseline Results (v1.0 → v2.0 on Full AIT-ADS, 2,655,821 Alerts)
- **M1 v2.0 (`backend/ml/m1_preprocess.py`):** Streams 8 scenarios (`2,293,628` Wazuh, `306,635` nested Suricata, `55,558` AMiner), excludes leakage fields (`host`, IPs, `ts_utc`, `scenario_id`, `rule.mitre`), extracts 48 features (8 categorical, 17 static, 10 DNS/URL/log entropy & flow ratios, 9 causal host rolling & burst acceleration, 4 causal `src_ip` 5-min rolling), writes `data/ait_ads/processed/ait_ads_features_v2.parquet` (`82.09 MB` in `83.87s`, `31,665 ev/s`).
- **M2 v2.0 (`backend/ml/m2_train_lgbm.py`):** 8-fold LOSO-CV (`random_seed=42`), 51 total features (48 + 3 train-only `log1p` frequency encodings), train-only categorical vocab (`__UNK__=0`), tempered phase-balanced train weights, Platt scaling + validation F1 `θ` selection, TreeSHAP verified (`2.048 ms/event`).
- **8-Fold Mean (Calibrated `θ`, v1.0 → v2.0):** `Precision` `0.9962 → 0.9976`, `Recall` `0.9373 → 0.9389`, `F1` `0.9651 → 0.9666`, `PR-AUC` `0.9582 → 0.9596`, `ROC-AUC` `0.9706 → 0.9733`, `FPR` `0.0005 → 0.0004`, CPU throughput `606,443 ev/s`.
- **Strong Phases/Sources (ML Path, v2.0):** `dirb` (`99.88%`), `wpscan` (`99.71%`), `privilege_escalation` (`72.51%`), `service_scans` (`60.03%`, `+6.89%`); `wazuh` (`99.25%`, FPR `0.0002`), `aminer` (`99.33%`).
- **Weak/Missed Phases/Sources (Target for M4 NLP Path & Label Refinement):** `service_stop` (`28.57%`, `+4.76%`), `webshell` (`19.01%`, `+1.65%`), `reverse_shell` (`7.32%`), `cracking` (`0.56%`), `dnsteal` (`0.00%`), `network_scans` (`0.00%`); `suricata` (`3.69%`). Raw audit confirmed >95% of `dnsteal`/`network_scans` `time_label` rows are benign background rules (`Dovecot`/`ClamAV`/`Suricata TLS`).

### 11.2 Frontend (`seng_491_team02_frontend/`, `main` + Step 0 RBAC)

#### Current Files & Tech Stack (`main`)
- **Stack:** React `^18.3.1`, React DOM `^18.3.1`, Vite `^6.0.5`, `@vitejs/plugin-react` `^4.3.4`, plain CSS (`src/styles.css`, 40 lines). No router, charting library (`recharts`/`d3`), or test runner (`vitest`) installed yet.
- `src/App.jsx` + `src/main.jsx`: Single-component SPA skeleton (`npm run dev` on port `5173`, builds to `dist/`, `npm run preview` on `4173`).
- `.env.example`: `VITE_API_BASE_URL=http://localhost:8000`.
- `Dockerfile`: `node:20-alpine` running `npm run dev` on port `5173`.
- `CONTRIBUTING.md`, `README.md`, `index.html`, `vite.config.js`, `project_details.md`.

#### Implemented in Frontend Skeleton (`src/App.jsx`)
- **Auth & Session:** Login card (`POST /auth/login`) storing `soc-token` and `soc-user` in `sessionStorage`; `POST /auth/logout` button; clears session if token/session error occurs.
- **Health Banner:** Polls `GET /health` on login/reload and displays status, DB state, alert count, model version, and `θ`.
- **Alert Ingestion & Table:** Inline form (`POST /alerts`) and simple alerts table (`GET /alerts?page=1&page_size=50`) with clickable rows and `ML`/`NLP` badges.
- **Inline Alert Detail & Verdict:** Selected alert card showing `what_happened`, `why_flagged`, `evidence`, `recommended_steps`, `attack_techniques`, `review_status`, and two feedback buttons (`true_positive`, `false_positive` via `POST /feedback`). JSX interpolation provides default HTML escaping (`SR-2`).
- **Reports Panel:** Lists up to 3 reports (`GET /reports?page=1&page_size=10`), generates an HTML report (`POST /reports`, **visible only to `administrator`**, aligned with `FR-2.7.2`), and downloads HTML (`GET /reports/{id}/download?format=html`).

#### Remaining Frontend Gaps (Skeleton vs. Target SRS v1.2 / SDD v1.4)

| Area | Current Skeleton (`src/App.jsx`) | Target SRS v1.2 / SDD v1.4 |
| --- | --- | --- |
| **9 SDD Screens** | Single-page combined Login / Alerts + Detail + Reports view | 9 dedicated screens with sidebar navigation: Login, Alerts List, Incidents List, Alert/Incident Detail, Routing & Metrics, ATT&CK View, Administration (hidden for Analysts), Reports, User Settings |
| **Charts & Visualization** | None (`evidence` rendered as plain `join(" | ")` text) | Recharts/D3 horizontal top-10 TreeSHAP bar chart, stacked Routing Split bar, evaluation metrics grid |
| **Filtering, Sorting & Paging** | Fixed `page=1&page_size=50`, no filter bar or column sorting | Filter bar (time, host, source, ML/NLP path, severity, score `[0..1]`, review status), sortable columns, pagination controls (`FR-1.1.1`–`1.1.3`) |
| **Bilingual & Async States** | No TR/EN toggle, no `Pending`/`Unverified`/`Failed` polling or badges | On-demand TR/EN explanation toggle (`GET /explanations/{id}?lang=tr|en`), auto-polling on `Pending`, visible `Unverified` badge (`FR-1.2.5`–`1.2.7`) |
| **Feedback Controls** | Only `true_positive` and `false_positive` buttons | Add `unsure`, `helpful` toggle, `incorrect_evidence` flag, ≤1,000-char comment box, and versioned Edit control (`FR-1.3.1`–`1.3.3`) |
| **Login Defaults** | Pre-fills `analyst`/`analyst123` in state | Empty initial inputs (SDD Table 7) |
| **Docker & Tests** | `Dockerfile` runs Vite dev server; zero frontend tests | Production static bundle / reverse-proxy serving + UI tests |

---

## 12. Two-Semester Roadmap & Milestones

- **Critical Path:** `T1.1 → T1.2 → T2.1 → T3.1 → T3.4 → T4.1 → T4.2 → T4.3 → T5.1 → T5.2 → T6.1 → T7.1 → T7.2 → T8.1 → T9.1 → T9.2`
- **SENG 491 (Fall, 12 tasks, 386 h):** Proposal (`T1.1`), Literature Review (`T1.2`), AIT-ADS Audit (`T1.3`), SRS v1.2 (`T2.1`), Project Plan (`T2.2`), SDD v1.4 & 15-Table ER (`T3.1`), Figma (`T3.2`), Docker/PG Setup (`T3.3`), Running Skeleton (`T3.4`), Skeleton pytest & ≤2m Demo Video (`T4.1`), Advisor Review (`T4.2`), Fall Jury Demo (`T4.3`, by 10 Jan 2027).
- **SENG 492 (Spring, 10 phases, 520 h):**
  - `T5.1` (P1, 15 Feb–08 Mar): M1 Chunked Ingest & LOSO-CV (`MB`, 48 h)
  - `T5.2` (P2, 12 Mar–04 Apr): M2–M3 LightGBM + TreeSHAP (`MB`, 50 h)
  - `T5.3` (P3, 12 Mar–04 Apr): M4 ELECTRA & M5 Correlation (`SUC/YAM`, 68 h)
  - `T6.1` (P4, 12 Apr–02 May): ATT&CK RAG & Isolated M6 LLM (`SUC/YAM`, 76 h)
  - `T6.2` (P5, 12 Apr–02 May): M8 FastAPI & M9 9-Screen UI (`ZNK`, 54 h)
  - `T7.1` (P6, 03–15 May): M7 AIT-ADS Eval & Baselines (`MB/YAM`, 42 h)
  - `T7.2` (P7, 20–29 May): CAM-LDS Transfer, Prompt Injection & Faithfulness (`SUC/YAM`, 64 h)
  - `T8.1` (P8, 30 May–05 Jun): Integration, Perf & SUS Usability Test (`ZNK`, 38 h)
  - `T9.1` (P9, 06–11 Jun): Final Report & User Manual (`ALL`, 48 h)
  - `T9.2` (P10, 12–16 Jun): Poster & Final Jury Demo (`ALL`, 32 h)
- **Milestones:** `M1` Req/Plan Freeze (27 Nov 2026) → `M2` SDD/Figma (03 Dec 2026) → `M3` Running Skeleton (18 Dec 2026) → `M4` Fall Jury Demo (10 Jan 2027) → `M5` Dual-Path ML/NLP Core (04 Apr 2027) → `M6` Full Local Stack & UI (02 May 2027) → `M7` Final Report & Jury Demo (16 Jun 2027).
