# Group 02 Frontend

React analyst dashboard for the Group 02 alert-triage system. It signs in through the FastAPI service, lists and submits alerts, shows routing and explanation details, records analyst feedback, and generates downloadable HTML summaries.

## Run locally

Requirements: Node.js 18+ and npm. Start the backend separately at `http://localhost:8000`.

```bash
npm install
npm run dev
```

Open `http://localhost:5173`. To use a backend at another address, set `VITE_API_BASE_URL` in a `.env` file.

The local demo analyst credentials are `analyst / analyst123`; the backend also provides an administrator account for API-only admin tasks. This frontend is the analyst view; user and job administration are available through the backend API.
