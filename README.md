# Group 02 SOC Alert-Triage Skeleton

An end-to-end demonstration of the Group 02 alert-triage design. A React analyst page signs in, submits and filters alerts, reads incident/explanation details, and records analyst feedback. FastAPI validates requests and stores alerts, sessions, feedback, jobs, reports and configuration in SQLite.

Risk scoring, natural-language classification, model training, evaluation and LLM explanations are deterministic placeholders in this running skeleton. Admin training/import/evaluation calls create queued job records; no model worker runs here.

## Run locally

Requirements: Python 3.11+, Node.js 18+ and npm.

### Backend

From the project directory, open a terminal:

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

On macOS/Linux, use `python3 -m venv .venv` and `source .venv/bin/activate` in place of the Windows activation commands. The local SQLite file is `backend/skeleton.db`. OpenAPI documentation is at `http://localhost:8000/docs`.

The first start seeds two demo accounts: `analyst / analyst123` and `admin / admin123`. Change these before using shared or non-demo data. Set `JWT_SECRET` to a private value and `CORS_ORIGINS` to the comma-separated frontend origins outside local development.

### Frontend

In a second terminal, from the project directory:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` and sign in with the analyst demo account. Set `VITE_API_BASE_URL` if the API is hosted somewhere other than `http://localhost:8000`.

### Docker Compose

From the project directory:

```bash
docker compose up --build
```

The UI is at `http://localhost:5173`; the API docs are at `http://localhost:8000/docs`.

## API surface

The canonical routes are listed below. The application routes also have `/api/v1` aliases; `/health` stays unversioned.

| Area | Routes |
| --- | --- |
| Session | `POST /auth/login`, `POST /auth/logout` |
| Alerts | `GET /alerts` (filters, sort, pagination), `POST /alerts`, `GET /alerts/{event_id}` |
| Incidents and explanations | `GET /incidents`, `GET /incidents/{incident_id}`, `GET /explanations/{event_id}?lang=en\|tr` |
| Analyst feedback | `POST /feedback`, `PUT /feedback/{feedback_id}`, `GET /users/me/preferences`, `PUT /users/me/preferences` |
| Reports | `POST /reports`, `GET /reports`, `GET /reports/{report_id}`, `GET /reports/{report_id}/download` |
| Admin users and configuration | `GET/POST /admin/users`, `GET/PATCH/DELETE /admin/users/{user_id}`, `GET/PUT /admin/config`, `GET /admin/config/changes` |
| Admin jobs | `POST /admin/import`, `POST /admin/train`, `POST /admin/evaluate`, `GET /admin/jobs`, `GET /admin/jobs/{job_id}` |
| Admin review | `GET /admin/feedback-summary`, `GET /admin/faithfulness/samples`, `POST /admin/faithfulness/reviews` |

Admin routes require an administrator session; analyst routes require a signed-in user. `PUT /admin/config` is the single threshold/configuration mutation route. There is no duplicate `/admin/threshold/apply` endpoint.

See [API_ALIGNMENT.md](API_ALIGNMENT.md) for route behavior, authorization and the mapping to the SRS/SDD review notes.
