"""Minimal FastAPI + SQLite Running Skeleton for Group 02 SOC Alert-Triage Framework.

End-to-end flow:
  React UI -> POST /api/v1/alerts (JSON) -> Risk Score + Dual-Path Route + Structured Explanation -> SQLite DB
"""

from datetime import datetime, timezone
import json
import os
import sqlite3
import uuid
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(os.path.dirname(__file__), "skeleton.db"))
ROUTING_THRESHOLD = 0.65
MODEL_VERSION = "lgbm-stub-v0.1"

app = FastAPI(
    title="Group 02 SOC Alert-Triage Running Skeleton",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.environ.get(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def build_stub_explanation(event_id: str, host: str, source_tool: str, rule_description: str, risk_score: float, route_path: str, severity: str) -> dict:
    """Builds a structured 4-block explanation stub matching the SDD v1.1 JSON contract."""
    techniques = ["T1110"] if "ssh" in rule_description.lower() or "login" in rule_description.lower() else ["T1059"]
    return {
        "incident_id": event_id,
        "what_happened": f"{source_tool} reported '{rule_description}' on host {host}.",
        "evidence": [
            f"event_id={event_id}",
            f"risk_score={risk_score:.3f} (threshold={ROUTING_THRESHOLD})",
            f"route_path={route_path}",
        ],
        "why_flagged": (
            f"Routed to ML path because risk_score ({risk_score:.3f}) >= theta ({ROUTING_THRESHOLD})."
            if route_path == "ML"
            else f"Routed to NLP recovery path because risk_score ({risk_score:.3f}) < theta ({ROUTING_THRESHOLD}) with suspicious alert text."
        ),
        "recommended_steps": [
            f"Inspect recent authentication and process logs on {host}.",
            "Verify whether the source IP or command activity matches authorized maintenance.",
        ],
        "attack_techniques": techniques,
        "severity": severity,
        "language": "en",
        "verification_status": "verified",
    }


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                event_id TEXT PRIMARY KEY,
                ts_utc TEXT NOT NULL,
                host TEXT NOT NULL,
                source_tool TEXT NOT NULL,
                rule_description TEXT NOT NULL,
                risk_score REAL NOT NULL,
                route_path TEXT NOT NULL,
                severity TEXT NOT NULL,
                model_version TEXT NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'unreviewed',
                explanation_json TEXT NOT NULL
            )
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if count == 0:
            seeds = [
                ("EVT-0001", "2026-11-26T10:12:04Z", "intranet-01", "Wazuh", "Multiple SSH authentication failures", 0.942, "ML", "critical"),
                ("EVT-0002", "2026-11-26T10:14:22Z", "web-srv-02", "Suricata", "Suspicious curl command payload in HTTP request", 0.318, "NLP", "high"),
                ("EVT-0003", "2026-11-26T10:19:11Z", "mail-01", "AMiner", "Anomalous sudo execution sequence", 0.785, "ML", "high"),
            ]
            for eid, ts, host, src, desc, sc, path, sev in seeds:
                exp = build_stub_explanation(eid, host, src, desc, sc, path, sev)
                conn.execute(
                    "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (eid, ts, host, src, desc, sc, path, sev, MODEL_VERSION, "unreviewed", json.dumps(exp)),
                )
        conn.commit()


class AlertIn(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    source_tool: str = Field(..., pattern="^(Wazuh|Suricata|AMiner)$")
    rule_description: str = Field(..., min_length=3, max_length=500)
    risk_score: float = Field(..., ge=0.0, le=1.0)


class ExplanationOut(BaseModel):
    incident_id: str
    what_happened: str
    evidence: List[str]
    why_flagged: str
    recommended_steps: List[str]
    attack_techniques: List[str]
    severity: str
    language: str
    verification_status: str


class AlertOut(AlertIn):
    event_id: str
    ts_utc: str
    route_path: str
    severity: str
    model_version: str
    review_status: str
    explanation: ExplanationOut


class FeedbackIn(BaseModel):
    event_id: str
    verdict: str = Field(..., pattern="^(true_positive|false_positive|unsure)$")


def row_to_alert_out(r: sqlite3.Row) -> AlertOut:
    return AlertOut(
        event_id=r["event_id"],
        ts_utc=r["ts_utc"],
        host=r["host"],
        source_tool=r["source_tool"],
        rule_description=r["rule_description"],
        risk_score=r["risk_score"],
        route_path=r["route_path"],
        severity=r["severity"],
        model_version=r["model_version"],
        review_status=r["review_status"],
        explanation=ExplanationOut(**json.loads(r["explanation_json"])),
    )


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/health")
def health_check():
    init_db()
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    return {
        "status": "ok",
        "database": "connected",
        "alert_count": total,
        "model_version": MODEL_VERSION,
        "routing_threshold_theta": ROUTING_THRESHOLD,
    }


@app.get("/api/v1/alerts", response_model=List[AlertOut])
def list_alerts(path: Optional[str] = None):
    init_db()
    query = "SELECT * FROM alerts"
    params = []
    if path in ("ML", "NLP"):
        query += " WHERE route_path = ?"
        params.append(path)
    query += " ORDER BY ts_utc DESC LIMIT 50"
    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [row_to_alert_out(r) for r in rows]


@app.get("/api/v1/alerts/{event_id}", response_model=AlertOut)
def get_alert(event_id: str):
    init_db()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE event_id = ?", (event_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return row_to_alert_out(row)


@app.post("/api/v1/alerts", response_model=AlertOut, status_code=201)
def create_alert(payload: AlertIn):
    init_db()
    event_id = f"EVT-{uuid.uuid4().hex[:6].upper()}"
    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    score = round(payload.risk_score, 3)
    route_path = "ML" if score >= ROUTING_THRESHOLD else "NLP"
    severity = "critical" if score >= 0.85 else ("high" if score >= 0.65 else "medium")
    exp = build_stub_explanation(event_id, payload.host, payload.source_tool, payload.rule_description, score, route_path, severity)
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (event_id, ts_utc, payload.host, payload.source_tool, payload.rule_description, score, route_path, severity, MODEL_VERSION, "unreviewed", json.dumps(exp)),
        )
        conn.commit()
    return AlertOut(
        event_id=event_id,
        ts_utc=ts_utc,
        host=payload.host,
        source_tool=payload.source_tool,
        rule_description=payload.rule_description,
        risk_score=score,
        route_path=route_path,
        severity=severity,
        model_version=MODEL_VERSION,
        review_status="unreviewed",
        explanation=ExplanationOut(**exp),
    )


@app.post("/api/v1/feedback")
def submit_feedback(payload: FeedbackIn):
    init_db()
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE alerts SET review_status = ? WHERE event_id = ?",
            (payload.verdict, payload.event_id),
        )
        conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "updated", "event_id": payload.event_id, "review_status": payload.verdict}
