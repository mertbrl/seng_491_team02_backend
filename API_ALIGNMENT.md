# API contract and SRS/SDD alignment

This route set follows SRS §3.1.4 and the M8/M9 interface descriptions in SDD §4.8 and §5.6. Application routes are exposed at the documented root paths and also under `/api/v1` for compatibility; `/health` stays unversioned.

## Sessions and user preferences

| Method | Route | Access | Behavior |
| --- | --- | --- | --- |
| `POST` | `/auth/login` | Public | Verify credentials; return a signed bearer token and role |
| `POST` | `/auth/logout` | Signed-in | Revoke the current session |
| `GET` / `PATCH` | `/users/me/preferences` | Signed-in | Read/update `lang_pref` (`en\|tr`) and `error_verbosity` (`short\|long`); `PUT` kept as alias |
| `GET` / `POST` | `/admin/users` | Administrator | List accounts / create an analyst or administrator |
| `GET` | `/admin/users/{user_id}` | Administrator | Read one account |
| `PATCH` / `DELETE` | `/admin/users/{user_id}` | Administrator | Update account fields / deactivate the account |

Passwords are salted `bcrypt` hashes (legacy `pbkdf2_sha256` hashes remain verifiable). The demo database seeds `analyst` and `admin` accounts for local use; set the corresponding `DEMO_*_PASSWORD` variables before first startup to override them.

## Analyst workflows

| Method | Route | Behavior |
| --- | --- | --- |
| `GET` | `/alerts` | Filter by time, host, source, route, score, severity and review status; sort and paginate |
| `POST` | `/alerts` | Validate and store an alert with score, route and explanation stub |
| `GET` | `/alerts/{event_id}` | Return alert fields, routing result and explanation |
| `GET` | `/incidents` | Return correlated incidents filtered by host, time, severity and score, with pagination |
| `GET` | `/incidents/{incident_id}` | Return an incident and its grouped alerts |
| `GET` | `/explanations/{event_id}?lang=en\|tr` | Return the explanation and its availability for the requested language |
| `POST` | `/feedback` | Store an event/incident verdict or explanation rating using `target_type`, `target_id`, label, comment and quality flags |
| `PUT` | `/feedback/{feedback_id}` | Edit the author's current feedback by creating a new version and retaining its audit history |
| `POST` | `/reports` | **Administrator only** — Generate an HTML performance/feedback/correlation summary and return its report ID |
| `GET` | `/reports` | List generated reports with paging and download links |
| `GET` | `/reports/{report_id}` | Read report metadata and summary |
| `GET` | `/reports/{report_id}/download?format=html` | Download the generated HTML report |

The skeleton's bilingual explanation is not implemented: a requested language is marked unavailable when no translation exists. The report contains live alert counts, not trained-model evaluation metrics.

## Administrator workflows

| Method | Route | Behavior |
| --- | --- | --- |
| `GET` | `/admin` | Administrator overview |
| `POST` | `/admin/import` | Create an import job record |
| `POST` | `/admin/train` | Create a training job record |
| `POST` | `/admin/evaluate` | Create an evaluation job record |
| `GET` | `/admin/jobs` | List jobs with optional status filter and paging |
| `GET` | `/admin/jobs/{job_id}` | Read job state, progress and summary |
| `GET` / `PUT` | `/admin/config` | Read configuration / update threshold and related settings |
| `GET` | `/admin/config/changes` | Read the immutable configuration-change audit log |
| `GET` | `/admin/feedback-summary` | Summarize verdicts, helpfulness and evidence errors |
| `GET` | `/admin/faithfulness/export` | Export explanation samples for manual review (`/samples` kept as alias) |
| `POST` | `/admin/faithfulness/import` | Store a manual explanation-quality review (`/reviews` kept as alias) |

The review notes identified `/admin/config` and `/admin/threshold/apply` as duplicate threshold mutations. This implementation keeps `PUT /admin/config` as the single canonical route; `/admin/threshold/apply` is intentionally absent. The same choice should be reflected in SRS §3.1.4 and the SDD.

## Running-skeleton boundary

Administrative import, training and evaluation requests return `202 Accepted` with a persisted `queued` job. This repository does not include a worker, trained classifier, ELECTRA model, local LLM or PDF generator. Those computations must replace the stubs when the full pipeline is integrated.

All routes except `/health` and `/auth/login` require a bearer token. Administrative routes require the `administrator` role. Invalid input returns FastAPI validation errors; missing resources return `404`, expired sessions return `401`, and analyst access to an administrator route returns `403`.
