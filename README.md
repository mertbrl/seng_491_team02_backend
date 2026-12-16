# Group 02 Backend

FastAPI service for the Group 02 explainable alert-triage system. It provides authenticated alert, incident, explanation, analyst-feedback, report, user-management, configuration and background-job APIs. Target PostgreSQL 15+ schema, roles, and Docker Compose orchestration live under `db/init/` and `docker-compose.yml`, while the running API skeleton currently stores state in SQLite (`backend/skeleton.db`). Scoring, training, evaluation and LLM explanation are documented stubs.

## Run with Docker Compose (PostgreSQL 15+ + Backend)

```powershell
docker compose up -d --build
```

This starts PostgreSQL 15 (`soc_triage_postgres`) initialized with `db/init/01_schema.sql` (15 tables + `v_latest_feedback` view) and `db/init/02_roles.sql` (4 least-privilege roles), plus the FastAPI backend on `http://localhost:8000`.

## Run locally

Requirements: Python 3.11+.

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

On macOS/Linux, create and activate the environment with `python3 -m venv .venv` and `source .venv/bin/activate`.

The API runs at `http://localhost:8000`; interactive docs are at `http://localhost:8000/docs`. First startup seeds local demo accounts: `analyst / analyst123` and `admin / admin123`. Override these passwords and `JWT_SECRET` before using shared data.

## API overview

- `POST /auth/login` and `POST /auth/logout`
- `GET/POST /alerts`, `GET /alerts/{event_id}`
- `GET /incidents`, `GET /incidents/{incident_id}`, `GET /explanations/{event_id}`
- `POST /feedback`, `PUT /feedback/{feedback_id}`, `POST/GET /reports`
- Administrator user/configuration endpoints, including `GET /admin/jobs` and `GET /admin/jobs/{job_id}`

See [API_ALIGNMENT.md](API_ALIGNMENT.md) for request behavior, role requirements, and the SRS/SDD route mapping. `PUT /admin/config` is the only threshold/configuration mutation route.

## Project Links & Demo

- **Frontend Repository:** https://github.com/mertbrl/seng_491_team02_frontend
- **Interactive UI Prototype (Figma):** https://www.figma.com/make/dDHQtbVhxulbQG1WyqME6u/SOC-Triage-Platform?t=k7cxeK53A33KXWSz-20&fullscreen=1
- **Demo Video (Google Drive):** https://drive.google.com/file/d/1GYSi0QWhhhisfX8Oacy4YYIKE8rinF-o/view?usp=sharing
