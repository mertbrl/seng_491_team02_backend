# Group 02 Running Skeleton

**Repository:** `seng_491_team02`

**Project:** AI-Based Anomaly Detection and LLM-Assisted Incident Assessment for Cyber Security: A Hybrid, Explainable Security Operations Framework  
**Team:** Mert Bursalıoğlu, Zeynep Nur Karabay, Yusuf Ali Mertyürek, Semih Utku Canverdi  
**Advisor:** Asst. Prof. Dr. Ayşe Nurdan Saran

## What this skeleton demonstrates

This is a small end-to-end slice of the SOC alert-triage system. The React page sends an alert to the FastAPI service, the service assigns an ML or NLP route based on the risk threshold, saves the alert and its structured explanation in SQLite, and returns the saved record for display. An analyst can submit a triage verdict, which is also persisted.

The score and explanation are deterministic demonstration stubs. They do not call a trained machine-learning model or a live language model.

## Components and API

| Component | Responsibility |
| --- | --- |
| `frontend/` | React 18 + Vite alert form, alert list, explanation and feedback controls |
| `backend/` | FastAPI validation, routing decision, explanation stub and feedback endpoint |
| SQLite | Persists seeded and submitted alerts; Docker Compose stores it in a named volume |

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Backend and database status |
| `GET` | `/api/v1/alerts` | List recent alerts; optional `?path=ML` or `?path=NLP` filter |
| `POST` | `/api/v1/alerts` | Validate and persist an alert, route it and return its explanation |
| `GET` | `/api/v1/alerts/{event_id}` | Read one persisted alert |
| `POST` | `/api/v1/feedback` | Persist an analyst verdict for an alert |

The API documentation is available at `http://localhost:8000/docs` while the backend is running.

## Prerequisites

- Python 3.11 or newer
- Node.js 18 or newer and npm
- Optional: Docker Desktop with Docker Compose v2

## Run locally

Open a terminal in this project directory.

### 1. Start the backend

Windows PowerShell:

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

macOS or Linux:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

The default database is `backend/skeleton.db`. Set `DATABASE_PATH` to use another location. The backend allows the local Vite origins by default; set `CORS_ORIGINS` to a comma-separated list when using another frontend origin.

### 2. Start the frontend

In a second terminal, from the project directory:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Submit an alert, select it in the table, inspect its score, route and explanation, then record a True Positive or False Positive verdict. Set `VITE_API_BASE_URL` if the backend is not at `http://localhost:8000`.

### Run with Docker Compose

From the project directory:

```bash
docker compose up --build
```

The UI is at `http://localhost:5173`; the API and Swagger UI are at `http://localhost:8000` and `http://localhost:8000/docs`.

## Example request

```bash
curl -X POST http://localhost:8000/api/v1/alerts \
  -H "Content-Type: application/json" \
  -d '{"host":"intranet-01","source_tool":"Wazuh","rule_description":"Multiple SSH authentication failures","risk_score":0.91}'
```

The response includes the persisted `event_id`, route, severity and structured explanation. Scores at or above `0.65` use the ML route; lower scores use the NLP route.

## Part B submission checklist

- Push this project to the team's Git repository and share its URL.
- Give the advisor access if the repository is private.
- Add a short demo video (no more than two minutes) or screenshots showing the running application.
- Ensure each team member has at least one commit in the repository.

The included `backend/tests/` contains API smoke tests. Run them from `backend/` with `pytest -v` when preparing a submission.
