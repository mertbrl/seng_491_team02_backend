"""Minimal FastAPI + SQLite Running Skeleton for Group 02 SOC Alert-Triage Framework.

End-to-end flow:
  React UI -> POST /api/v1/alerts (JSON) -> Risk Score + Dual-Path Route + Structured Explanation -> SQLite DB
"""

from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import html
import json
import os
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional

import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, model_validator

DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(os.path.dirname(__file__), "skeleton.db"))
ROUTING_THRESHOLD = 0.65
MODEL_VERSION = "lgbm-stub-v0.1"
JWT_SECRET = os.environ.get("JWT_SECRET", "local-running-skeleton-change-me").encode()
TOKEN_TTL_SECONDS = 30 * 60
TOKEN_MAX_SECONDS = 7 * 24 * 60 * 60
bearer_scheme = HTTPBearer(auto_error=False)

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


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, encoded: str) -> bool:
    try:
        if encoded.startswith("$2"):
            return bcrypt.checkpw(password.encode("utf-8"), encoded.encode("utf-8"))
        algorithm, salt_hex, digest_hex = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 180_000)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_access_token(user_id: str, session_id: str) -> str:
    now = int(time.time())
    header = _b64(b'{"alg":"HS256","typ":"JWT"}')
    payload = _b64(json.dumps({"sub": user_id, "sid": session_id, "iat": now, "exp": now + TOKEN_MAX_SECONDS}, separators=(",", ":")).encode())
    unsigned = f"{header}.{payload}"
    signature = _b64(hmac.new(JWT_SECRET, unsigned.encode(), hashlib.sha256).digest())
    return f"{unsigned}.{signature}"


def decode_access_token(token: str) -> dict:
    try:
        header, payload, signature = token.split(".")
        unsigned = f"{header}.{payload}"
        expected = _b64(hmac.new(JWT_SECRET, unsigned.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid signature")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if claims["exp"] < int(time.time()):
            raise ValueError("Expired token")
        return claims
    except (ValueError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"})


def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme)) -> dict:
    init_db()
    if credentials is None:
        raise HTTPException(status_code=401, detail="Bearer token required", headers={"WWW-Authenticate": "Bearer"})
    claims = decode_access_token(credentials.credentials)
    now = time.time()
    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT u.user_id, u.username, u.role, u.lang_pref, u.active, s.session_id, s.last_seen, s.revoked "
            "FROM sessions s JOIN users u ON u.user_id = s.user_id WHERE s.session_id = ? AND s.token_hash = ?",
            (claims.get("sid"), token_hash),
        ).fetchone()
        if not row or row["revoked"] or not row["active"] or row["user_id"] != claims.get("sub"):
            raise HTTPException(status_code=401, detail="Session is no longer active", headers={"WWW-Authenticate": "Bearer"})
        if now - row["last_seen"] > TOKEN_TTL_SECONDS:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (row["session_id"],))
            raise HTTPException(status_code=401, detail="Session expired after inactivity", headers={"WWW-Authenticate": "Bearer"})
        conn.execute("UPDATE sessions SET last_seen = ? WHERE session_id = ?", (now, row["session_id"]))
        return dict(row)


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"] != "administrator":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return user


def build_stub_explanation(event_id: str, host: str, source_tool: str, rule_description: str, risk_score: float, route_path: str, severity: str, threshold: float = ROUTING_THRESHOLD) -> dict:
    """Builds a structured 4-block explanation stub matching the SDD v1.1 JSON contract."""
    techniques = ["T1110"] if "ssh" in rule_description.lower() or "login" in rule_description.lower() else ["T1059"]
    return {
        "incident_id": event_id,
        "what_happened": f"{source_tool} reported '{rule_description}' on host {host}.",
        "evidence": [
            f"event_id={event_id}",
            f"risk_score={risk_score:.3f} (threshold={threshold})",
            f"route_path={route_path}",
        ],
        "why_flagged": (
            f"Routed to ML path because risk_score ({risk_score:.3f}) >= theta ({threshold})."
            if route_path == "ML"
            else f"Routed to NLP recovery path because risk_score ({risk_score:.3f}) < theta ({threshold}) with suspicious alert text."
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
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('analyst', 'administrator')),
                lang_pref TEXT NOT NULL DEFAULT 'en',
                error_verbosity TEXT NOT NULL DEFAULT 'short',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(user_id),
                token_hash TEXT NOT NULL,
                created_at REAL NOT NULL,
                last_seen REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                job_type TEXT NOT NULL,
                status TEXT NOT NULL,
                progress REAL NOT NULL DEFAULT 0,
                message TEXT NOT NULL,
                summary_json TEXT NOT NULL DEFAULT '{}',
                created_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                report_id TEXT PRIMARY KEY,
                report_type TEXT NOT NULL,
                status TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                html_content TEXT NOT NULL,
                created_by TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feedback (
                feedback_id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL DEFAULT 'event',
                target_id TEXT NOT NULL,
                event_id TEXT,
                user_id TEXT,
                label TEXT NOT NULL,
                comment TEXT NOT NULL DEFAULT '',
                helpful INTEGER,
                incorrect_evidence INTEGER NOT NULL DEFAULT 0,
                model_version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                is_current INTEGER NOT NULL DEFAULT 1,
                previous_feedback_id TEXT
            );
            CREATE TABLE IF NOT EXISTS config (
                config_id INTEGER PRIMARY KEY CHECK(config_id = 1),
                threshold REAL NOT NULL,
                window_minutes INTEGER NOT NULL,
                top_k INTEGER NOT NULL,
                default_language TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS config_changes (
                change_id TEXT PRIMARY KEY,
                user_id TEXT,
                changed_at TEXT NOT NULL,
                old_value_json TEXT NOT NULL,
                new_value_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                start_utc TEXT NOT NULL,
                end_utc TEXT NOT NULL,
                hosts_json TEXT NOT NULL,
                event_ids_json TEXT NOT NULL,
                max_risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'unreviewed'
            );
            CREATE TABLE IF NOT EXISTS explanation_reviews (
                review_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                reviewer_id TEXT NOT NULL REFERENCES users(user_id),
                helpful INTEGER NOT NULL,
                incorrect_evidence INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT ''
            );
            """
        )
        feedback_columns = {row["name"] for row in conn.execute("PRAGMA table_info(feedback)").fetchall()}
        if "target_type" not in feedback_columns:
            conn.execute("ALTER TABLE feedback ADD COLUMN target_type TEXT NOT NULL DEFAULT 'event'")
        if "target_id" not in feedback_columns:
            conn.execute("ALTER TABLE feedback ADD COLUMN target_id TEXT")
            conn.execute("UPDATE feedback SET target_id = event_id WHERE target_id IS NULL")
        if "version" not in feedback_columns:
            conn.execute("ALTER TABLE feedback ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
        if "is_current" not in feedback_columns:
            conn.execute("ALTER TABLE feedback ADD COLUMN is_current INTEGER NOT NULL DEFAULT 1")
        if "previous_feedback_id" not in feedback_columns:
            conn.execute("ALTER TABLE feedback ADD COLUMN previous_feedback_id TEXT")
        if conn.execute("SELECT 1 FROM config WHERE config_id = 1").fetchone() is None:
            conn.execute(
                "INSERT INTO config VALUES (1, ?, 15, 10, 'en')",
                (ROUTING_THRESHOLD,),
            )
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None:
            now = datetime.now(timezone.utc).isoformat()
            for username, password, role in (
                ("admin", os.environ.get("DEMO_ADMIN_PASSWORD", "admin123"), "administrator"),
                ("analyst", os.environ.get("DEMO_ANALYST_PASSWORD", "analyst123"), "analyst"),
            ):
                conn.execute(
                    "INSERT INTO users (user_id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                    (uuid.uuid4().hex, username, hash_password(password), role, now),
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


class AlertPage(BaseModel):
    items: List[AlertOut]
    page: int
    page_size: int
    total: int


class FeedbackIn(BaseModel):
    target_type: Optional[str] = Field(default=None, pattern="^(event|incident|explanation)$")
    target_id: Optional[str] = None
    event_id: Optional[str] = None
    incident_id: Optional[str] = None
    verdict: Optional[str] = Field(default=None, pattern="^(true_positive|false_positive|unsure)$")
    label: Optional[str] = Field(default=None, pattern="^(true_positive|false_positive|unsure)$")
    comment: str = Field(default="", max_length=1000)
    helpful: Optional[bool] = None
    incorrect_evidence: bool = False

    @model_validator(mode="after")
    def validate_target_and_label(self):
        if self.target_type:
            if not self.target_id or self.event_id or self.incident_id:
                raise ValueError("Provide target_type and target_id, or use event_id/incident_id")
        elif bool(self.event_id) == bool(self.incident_id) or self.target_id:
            raise ValueError("Provide target_type with target_id, or exactly one of event_id or incident_id")
        if not self.verdict and not self.label and self.helpful is None and not self.incorrect_evidence:
            raise ValueError("Provide a verdict/label or an explanation helpfulness rating")
        if self.verdict and self.label and self.verdict != self.label:
            raise ValueError("verdict and label must match when both are supplied")
        return self

    @property
    def selected_label(self) -> str:
        return self.label or self.verdict or "explanation_rating"

    @property
    def selected_target_type(self) -> str:
        return self.target_type or ("event" if self.event_id else "incident")

    @property
    def selected_target_id(self) -> str:
        return self.target_id or self.event_id or self.incident_id or ""


class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[A-Za-z0-9_.-]+$")
    password: str = Field(..., min_length=8, max_length=256)
    role: str = Field(..., pattern="^(analyst|administrator)$")
    lang_pref: str = Field(default="en", pattern="^(en|tr)$")


class UserUpdate(BaseModel):
    role: Optional[str] = Field(default=None, pattern="^(analyst|administrator)$")
    active: Optional[bool] = None
    lang_pref: Optional[str] = Field(default=None, pattern="^(en|tr)$")
    password: Optional[str] = Field(default=None, min_length=8, max_length=256)


class PreferencesUpdate(BaseModel):
    lang_pref: str = Field(..., pattern="^(en|tr)$")
    error_verbosity: str = Field(default="short", pattern="^(short|long)$")


class ConfigUpdate(BaseModel):
    threshold: Optional[float] = Field(default=None, ge=0, le=1)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    top_k: Optional[int] = Field(default=None, ge=1, le=50)
    default_language: Optional[str] = Field(default=None, pattern="^(en|tr)$")


class JobRequest(BaseModel):
    dataset_path: Optional[str] = Field(default=None, min_length=1, max_length=512)
    config: Dict[str, Any] = Field(default_factory=dict)


class ReportRequest(BaseModel):
    report_type: str = Field(default="performance", pattern="^(performance|feedback|correlation)$")
    from_utc: Optional[str] = None
    to_utc: Optional[str] = None


class FaithfulnessReviewIn(BaseModel):
    event_id: str
    helpful: bool
    incorrect_evidence: bool = False
    notes: str = Field(default="", max_length=1000)


class IncidentOut(BaseModel):
    incident_id: str
    start_utc: str
    end_utc: str
    hosts: List[str]
    event_ids: List[str]
    max_risk_score: float
    severity: str
    review_status: str


class IncidentPage(BaseModel):
    items: List[IncidentOut]
    page: int
    page_size: int
    total: int


class UserOut(BaseModel):
    user_id: str
    username: str
    role: str
    lang_pref: str
    active: bool
    created_at: str


class JobOut(BaseModel):
    job_id: str
    job_type: str
    status: str
    progress: float
    message: str
    summary: Dict[str, Any]
    created_at: str
    updated_at: str


class JobPage(BaseModel):
    items: List[JobOut]
    page: int
    page_size: int
    total: int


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
        config = conn.execute("SELECT * FROM config WHERE config_id = 1").fetchone()
    return {
        "status": "ok",
        "database": "connected",
        "alert_count": total,
        "model_version": MODEL_VERSION,
        "routing_threshold_theta": config["threshold"],
    }


@app.get("/alerts", response_model=AlertPage)
@app.get("/api/v1/alerts", response_model=AlertPage, include_in_schema=False)
def list_alerts(
    path: Optional[str] = Query(default=None, pattern="^(ML|NLP)$"),
    host: Optional[str] = None,
    source_tool: Optional[str] = Query(default=None, pattern="^(Wazuh|Suricata|AMiner)$"),
    severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
    review_status: Optional[str] = Query(default=None, pattern="^(unreviewed|true_positive|false_positive|unsure|reviewed)$"),
    score_min: Optional[float] = Query(default=None, ge=0, le=1),
    score_max: Optional[float] = Query(default=None, ge=0, le=1),
    from_utc: Optional[str] = None,
    to_utc: Optional[str] = None,
    sort_by: str = Query(default="ts_utc", pattern="^(ts_utc|risk_score|severity|host)$"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    user: dict = Depends(get_current_user),
):
    init_db()
    if score_min is not None and score_max is not None and score_min > score_max:
        raise HTTPException(status_code=422, detail={"field": "score_min", "message": "must be less than or equal to score_max"})
    from_utc, to_utc = _validated_range(from_utc, to_utc)
    clauses = []
    params = []
    if path in ("ML", "NLP"):
        clauses.append("route_path = ?")
        params.append(path)
    for column, value in (("host", host), ("source_tool", source_tool), ("severity", severity), ("review_status", review_status)):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    for column, value, op in (("risk_score", score_min, ">="), ("risk_score", score_max, "<="), ("ts_utc", from_utc, ">="), ("ts_utc", to_utc, "<=")):
        if value is not None:
            clauses.append(f"{column} {op} ?")
            params.append(value)
    where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
    order_column = {"ts_utc": "ts_utc", "risk_score": "risk_score", "severity": "risk_score", "host": "host"}[sort_by]
    offset = (page - 1) * page_size
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts" + where_sql, params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM alerts{where_sql} ORDER BY {order_column} {sort_order.upper()} LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return AlertPage(items=[row_to_alert_out(r) for r in rows], page=page, page_size=page_size, total=total)


@app.get("/alerts/{event_id}", response_model=AlertOut)
@app.get("/api/v1/alerts/{event_id}", response_model=AlertOut, include_in_schema=False)
def get_alert(event_id: str, user: dict = Depends(get_current_user)):
    init_db()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE event_id = ?", (event_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return row_to_alert_out(row)


@app.post("/alerts", response_model=AlertOut, status_code=201)
@app.post("/api/v1/alerts", response_model=AlertOut, status_code=201, include_in_schema=False)
def create_alert(payload: AlertIn, user: dict = Depends(get_current_user)):
    init_db()
    event_id = f"EVT-{uuid.uuid4().hex[:6].upper()}"
    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    score = round(payload.risk_score, 3)
    with get_conn() as conn:
        threshold = conn.execute("SELECT threshold FROM config WHERE config_id = 1").fetchone()[0]
    route_path = "ML" if score >= threshold else "NLP"
    severity = "critical" if score >= 0.85 else ("high" if score >= 0.65 else "medium")
    exp = build_stub_explanation(event_id, payload.host, payload.source_tool, payload.rule_description, score, route_path, severity, threshold)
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


@app.post("/feedback")
@app.post("/api/v1/feedback", include_in_schema=False)
def submit_feedback(payload: FeedbackIn, user: dict = Depends(get_current_user)):
    return _record_feedback(payload, user)


@app.put("/feedback/{feedback_id}")
@app.put("/api/v1/feedback/{feedback_id}", include_in_schema=False)
def edit_feedback(feedback_id: str, payload: FeedbackIn, user: dict = Depends(get_current_user)):
    return _record_feedback(payload, user, feedback_id=feedback_id)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record_feedback(payload: FeedbackIn, user: dict, feedback_id: Optional[str] = None) -> dict:
    init_db()
    now = _utc_now()
    label = payload.selected_label
    target_type = payload.selected_target_type
    target_id = payload.selected_target_id
    with get_conn() as conn:
        if target_type in ("event", "explanation"):
            target = conn.execute("SELECT model_version FROM alerts WHERE event_id = ?", (target_id,)).fetchone()
        else:
            _refresh_incidents(conn)
            target = conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (target_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail=f"{target_type.title()} not found")
        previous = None
        if feedback_id:
            previous = conn.execute(
                "SELECT * FROM feedback WHERE feedback_id = ? AND user_id = ? AND is_current = 1",
                (feedback_id, user["user_id"]),
            ).fetchone()
            if not previous:
                raise HTTPException(status_code=404, detail="Current feedback entry not found")
            if previous["target_type"] != target_type or previous["target_id"] != target_id:
                raise HTTPException(status_code=400, detail="Feedback target cannot be changed")
        else:
            previous = conn.execute(
                "SELECT * FROM feedback WHERE target_type = ? AND target_id = ? AND user_id = ? AND is_current = 1 ORDER BY version DESC LIMIT 1",
                (target_type, target_id, user["user_id"]),
            ).fetchone()
        if previous:
            conn.execute("UPDATE feedback SET is_current = 0 WHERE feedback_id = ?", (previous["feedback_id"],))
        new_feedback_id = uuid.uuid4().hex
        version = previous["version"] + 1 if previous else 1
        model_version = target["model_version"] if target_type in ("event", "explanation") else MODEL_VERSION
        event_id = target_id if target_type in ("event", "explanation") else None
        conn.execute(
            "INSERT INTO feedback (feedback_id, target_type, target_id, event_id, user_id, label, comment, helpful, incorrect_evidence, model_version, created_at, version, is_current, previous_feedback_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (new_feedback_id, target_type, target_id, event_id, user["user_id"], label, payload.comment,
             None if payload.helpful is None else int(payload.helpful), int(payload.incorrect_evidence), model_version,
             now, version, previous["feedback_id"] if previous else None),
        )
        if target_type == "event" and (payload.label or payload.verdict):
            conn.execute("UPDATE alerts SET review_status = ? WHERE event_id = ?", (label, target_id))
        elif target_type == "incident" and (payload.label or payload.verdict):
            conn.execute("UPDATE incidents SET review_status = ? WHERE incident_id = ?", (label, target_id))
    return {"feedback_id": new_feedback_id, "version": version, "status": "recorded",
            "target_type": target_type, "target_id": target_id, "label": label, "review_status": label}


def _validated_range(from_utc: Optional[str], to_utc: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    parsed = []
    for name, value in (("from_utc", from_utc), ("to_utc", to_utc)):
        if value is None:
            parsed.append(None)
            continue
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("UTC offset is required")
            parsed.append(timestamp.astimezone(timezone.utc))
        except ValueError:
            raise HTTPException(status_code=422, detail={"field": name, "message": "must be an ISO 8601 timestamp with UTC offset"})
    start, end = parsed
    if start and end and start > end:
        raise HTTPException(status_code=422, detail={"field": "from_utc", "message": "must be earlier than or equal to to_utc"})
    return tuple(t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None for t in (start, end))


def _create_job(job_type: str, payload: JobRequest, user: dict) -> dict:
    now = _utc_now()
    job_id = f"JOB-{uuid.uuid4().hex[:10].upper()}"
    summary = {"dataset_path": payload.dataset_path, "config": payload.config, "execution": "skeleton_stub"}
    message = "Queued for the background worker. This skeleton records the job contract; it does not run ML training or evaluation."
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (job_id, job_type, status, progress, message, summary_json, created_by, created_at, updated_at) "
            "VALUES (?, ?, 'queued', 0, ?, ?, ?, ?, ?)",
            (job_id, job_type, message, json.dumps(summary), user["user_id"], now, now),
        )
    return {"job_id": job_id, "job_type": job_type, "status": "queued", "progress": 0,
            "message": message, "summary": summary, "created_at": now, "updated_at": now}


def _job_out(row: sqlite3.Row) -> dict:
    return {"job_id": row["job_id"], "job_type": row["job_type"], "status": row["status"],
            "progress": row["progress"], "message": row["message"], "summary": json.loads(row["summary_json"]),
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


@app.post("/auth/login")
@app.post("/api/v1/auth/login", include_in_schema=False)
def login(payload: LoginIn):
    init_db()
    with get_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ? AND active = 1", (payload.username,)).fetchone()
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    session_id = uuid.uuid4().hex
    token = make_access_token(user["user_id"], session_id)
    now = time.time()
    with get_conn() as conn:
        conn.execute("INSERT INTO sessions (session_id, user_id, token_hash, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                     (session_id, user["user_id"], hashlib.sha256(token.encode()).hexdigest(), now, now))
    return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL_SECONDS,
            "user": {"user_id": user["user_id"], "username": user["username"], "role": user["role"], "lang_pref": user["lang_pref"]}}


@app.post("/auth/logout")
@app.post("/api/v1/auth/logout", include_in_schema=False)
def logout(user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (user["session_id"],))
    return {"status": "logged_out"}


def _normalize_error_verbosity(value: str) -> str:
    return {"normal": "short", "verbose": "long"}.get(value, value)


@app.get("/users/me/preferences")
@app.get("/api/v1/users/me/preferences", include_in_schema=False)
def get_preferences(user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        row = conn.execute("SELECT lang_pref, error_verbosity FROM users WHERE user_id = ?", (user["user_id"],)).fetchone()
    return {"lang_pref": row["lang_pref"], "error_verbosity": _normalize_error_verbosity(row["error_verbosity"])}


@app.patch("/users/me/preferences")
@app.patch("/api/v1/users/me/preferences", include_in_schema=False)
@app.put("/users/me/preferences", include_in_schema=False)
@app.put("/api/v1/users/me/preferences", include_in_schema=False)
def update_preferences(payload: PreferencesUpdate, user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        conn.execute("UPDATE users SET lang_pref = ?, error_verbosity = ? WHERE user_id = ?",
                     (payload.lang_pref, payload.error_verbosity, user["user_id"]))
    return {"lang_pref": payload.lang_pref, "error_verbosity": payload.error_verbosity}


@app.get("/admin/users", response_model=List[UserOut])
@app.get("/api/v1/admin/users", response_model=List[UserOut], include_in_schema=False)
def list_users(user: dict = Depends(require_admin)):
    with get_conn() as conn:
        rows = conn.execute("SELECT user_id, username, role, lang_pref, active, created_at FROM users ORDER BY username").fetchall()
    return [dict(row) for row in rows]


@app.get("/admin/users/{user_id}", response_model=UserOut)
@app.get("/api/v1/admin/users/{user_id}", response_model=UserOut, include_in_schema=False)
def get_user(user_id: str, user: dict = Depends(require_admin)):
    with get_conn() as conn:
        row = conn.execute("SELECT user_id, username, role, lang_pref, active, created_at FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return dict(row)


@app.post("/admin/users", response_model=UserOut, status_code=201)
@app.post("/api/v1/admin/users", response_model=UserOut, status_code=201, include_in_schema=False)
def create_user(payload: UserCreate, user: dict = Depends(require_admin)):
    user_id, now = uuid.uuid4().hex, _utc_now()
    try:
        with get_conn() as conn:
            conn.execute("INSERT INTO users (user_id, username, password_hash, role, lang_pref, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                         (user_id, payload.username, hash_password(payload.password), payload.role, payload.lang_pref, now))
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    return {"user_id": user_id, "username": payload.username, "role": payload.role,
            "lang_pref": payload.lang_pref, "active": True, "created_at": now}


@app.patch("/admin/users/{user_id}", response_model=UserOut)
@app.patch("/api/v1/admin/users/{user_id}", response_model=UserOut, include_in_schema=False)
def update_user(user_id: str, payload: UserUpdate, actor: dict = Depends(require_admin)):
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=422, detail="At least one user field must be supplied")
    if user_id == actor["user_id"] and changes.get("active") is False:
        raise HTTPException(status_code=400, detail="An administrator cannot deactivate their own account")
    if "password" in changes:
        changes["password_hash"] = hash_password(changes.pop("password"))
    if "active" in changes:
        changes["active"] = int(changes["active"])
    assignments = ", ".join(f"{key} = ?" for key in changes)
    with get_conn() as conn:
        cur = conn.execute(f"UPDATE users SET {assignments} WHERE user_id = ?", [*changes.values(), user_id])
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="User not found")
        row = conn.execute("SELECT user_id, username, role, lang_pref, active, created_at FROM users WHERE user_id = ?", (user_id,)).fetchone()
    return dict(row)


@app.delete("/admin/users/{user_id}", status_code=204)
@app.delete("/api/v1/admin/users/{user_id}", status_code=204, include_in_schema=False)
def deactivate_user(user_id: str, actor: dict = Depends(require_admin)):
    if user_id == actor["user_id"]:
        raise HTTPException(status_code=400, detail="An administrator cannot deactivate their own account")
    with get_conn() as conn:
        target = conn.execute("SELECT role, active FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        if target["role"] == "administrator" and target["active"]:
            count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'administrator' AND active = 1").fetchone()[0]
            if count <= 1:
                raise HTTPException(status_code=409, detail="The last active administrator cannot be deactivated")
        conn.execute("UPDATE users SET active = 0 WHERE user_id = ?", (user_id,))
        conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))


@app.get("/admin/config")
@app.get("/api/v1/admin/config", include_in_schema=False)
def get_config(user: dict = Depends(require_admin)):
    with get_conn() as conn:
        row = conn.execute("SELECT threshold, window_minutes, top_k, default_language FROM config WHERE config_id = 1").fetchone()
    return dict(row)


@app.put("/admin/config")
@app.put("/api/v1/admin/config", include_in_schema=False)
def update_config(payload: ConfigUpdate, user: dict = Depends(require_admin)):
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=422, detail="At least one configuration value must be supplied")
    with get_conn() as conn:
        old = dict(conn.execute("SELECT threshold, window_minutes, top_k, default_language FROM config WHERE config_id = 1").fetchone())
        new = {**old, **changes}
        conn.execute("UPDATE config SET threshold = ?, window_minutes = ?, top_k = ?, default_language = ? WHERE config_id = 1",
                     (new["threshold"], new["window_minutes"], new["top_k"], new["default_language"]))
        conn.execute("INSERT INTO config_changes VALUES (?, ?, ?, ?, ?)",
                     (uuid.uuid4().hex, user["user_id"], _utc_now(), json.dumps(old), json.dumps(new)))
    return new


@app.get("/admin/config/changes")
@app.get("/api/v1/admin/config/changes", include_in_schema=False)
def list_config_changes(page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=1, le=100),
                        user: dict = Depends(require_admin)):
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM config_changes").fetchone()[0]
        rows = conn.execute(
            "SELECT c.change_id, c.changed_at, c.old_value_json, c.new_value_json, u.username "
            "FROM config_changes c LEFT JOIN users u ON u.user_id = c.user_id "
            "ORDER BY c.changed_at DESC LIMIT ? OFFSET ?",
            (page_size, (page - 1) * page_size),
        ).fetchall()
    return {"items": [{"change_id": r["change_id"], "changed_at": r["changed_at"], "username": r["username"],
                       "old_value": json.loads(r["old_value_json"]), "new_value": json.loads(r["new_value_json"])} for r in rows],
            "page": page, "page_size": page_size, "total": total}


@app.get("/admin")
@app.get("/api/v1/admin", include_in_schema=False)
def admin_overview(user: dict = Depends(require_admin)):
    with get_conn() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users WHERE active = 1").fetchone()[0]
        jobs = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')").fetchone()[0]
        alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        config = dict(conn.execute("SELECT threshold, window_minutes, top_k, default_language FROM config WHERE config_id = 1").fetchone())
    return {"active_users": users, "active_jobs": jobs, "alert_count": alerts, "config": config}


@app.post("/admin/import", response_model=JobOut, status_code=202)
@app.post("/api/v1/admin/import", response_model=JobOut, status_code=202, include_in_schema=False)
def start_import(payload: JobRequest, user: dict = Depends(require_admin)):
    return _create_job("import", payload, user)


@app.post("/admin/train", response_model=JobOut, status_code=202)
@app.post("/api/v1/admin/train", response_model=JobOut, status_code=202, include_in_schema=False)
def start_training(payload: JobRequest, user: dict = Depends(require_admin)):
    return _create_job("train", payload, user)


@app.post("/admin/evaluate", response_model=JobOut, status_code=202)
@app.post("/api/v1/admin/evaluate", response_model=JobOut, status_code=202, include_in_schema=False)
def start_evaluation(payload: JobRequest, user: dict = Depends(require_admin)):
    return _create_job("evaluate", payload, user)


@app.get("/admin/jobs", response_model=JobPage)
@app.get("/api/v1/admin/jobs", response_model=JobPage, include_in_schema=False)
def list_jobs(job_status: Optional[str] = Query(default=None, alias="status"), page: int = Query(default=1, ge=1),
              page_size: int = Query(default=50, ge=1, le=100), user: dict = Depends(require_admin)):
    clauses, params = [], []
    if job_status:
        clauses.append("status = ?")
        params.append(job_status)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM jobs" + where, params).fetchone()[0]
        rows = conn.execute(f"SELECT * FROM jobs{where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                            [*params, page_size, (page - 1) * page_size]).fetchall()
    return JobPage(items=[_job_out(row) for row in rows], page=page, page_size=page_size, total=total)


@app.get("/admin/jobs/{job_id}", response_model=JobOut)
@app.get("/api/v1/admin/jobs/{job_id}", response_model=JobOut, include_in_schema=False)
def get_job(job_id: str, user: dict = Depends(require_admin)):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Job not found")
    return _job_out(row)


def _refresh_incidents(conn: sqlite3.Connection) -> None:
    rows = conn.execute("SELECT * FROM alerts ORDER BY ts_utc").fetchall()
    config = conn.execute("SELECT window_minutes FROM config WHERE config_id = 1").fetchone()
    window_seconds = (config["window_minutes"] if config else 15) * 60
    groups_by_host: Dict[str, List[List[sqlite3.Row]]] = {}
    for row in rows:
        groups = groups_by_host.setdefault(row["host"], [])
        if groups:
            try:
                gap = (datetime.fromisoformat(row["ts_utc"].replace("Z", "+00:00")) -
                       datetime.fromisoformat(groups[-1][-1]["ts_utc"].replace("Z", "+00:00"))).total_seconds()
            except ValueError:
                gap = window_seconds + 1
            if 0 <= gap <= window_seconds:
                groups[-1].append(row)
                continue
        groups.append([row])
    previous_reviews = {row["incident_id"]: row["review_status"] for row in conn.execute("SELECT incident_id, review_status FROM incidents").fetchall()}
    conn.execute("DELETE FROM incidents")
    groups = sorted((group for host_groups in groups_by_host.values() for group in host_groups), key=lambda group: group[0]["ts_utc"])
    for group in groups:
        event_ids = [row["event_id"] for row in group]
        incident_id = "INC-" + uuid.uuid5(uuid.NAMESPACE_URL, ",".join(event_ids)).hex[:10].upper()
        top = max(row["risk_score"] for row in group)
        severity = "critical" if top >= 0.85 else ("high" if top >= 0.65 else "medium")
        review_status = previous_reviews.get(incident_id, "unreviewed" if all(row["review_status"] == "unreviewed" for row in group) else "reviewed")
        conn.execute("INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (incident_id, group[0]["ts_utc"], group[-1]["ts_utc"], json.dumps(sorted({row["host"] for row in group})),
                      json.dumps(event_ids), top, severity, review_status))


@app.get("/incidents", response_model=IncidentPage)
@app.get("/api/v1/incidents", response_model=IncidentPage, include_in_schema=False)
def list_incidents(page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=1, le=100),
                   host: Optional[str] = None, severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
                   score_min: Optional[float] = Query(default=None, ge=0, le=1), score_max: Optional[float] = Query(default=None, ge=0, le=1),
                   from_utc: Optional[str] = None, to_utc: Optional[str] = None,
                   user: dict = Depends(get_current_user)):
    init_db()
    if score_min is not None and score_max is not None and score_min > score_max:
        raise HTTPException(status_code=422, detail={"field": "score_min", "message": "must be less than or equal to score_max"})
    from_utc, to_utc = _validated_range(from_utc, to_utc)
    with get_conn() as conn:
        _refresh_incidents(conn)
        clauses, params = [], []
        if host:
            clauses.append("hosts_json LIKE ?")
            params.append(f"%{host}%")
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if score_min is not None:
            clauses.append("max_risk_score >= ?")
            params.append(score_min)
        if score_max is not None:
            clauses.append("max_risk_score <= ?")
            params.append(score_max)
        if from_utc:
            clauses.append("end_utc >= ?")
            params.append(from_utc)
        if to_utc:
            clauses.append("start_utc <= ?")
            params.append(to_utc)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = conn.execute("SELECT COUNT(*) FROM incidents" + where, params).fetchone()[0]
        rows = conn.execute("SELECT * FROM incidents" + where + " ORDER BY start_utc DESC LIMIT ? OFFSET ?",
                            [*params, page_size, (page - 1) * page_size]).fetchall()
    items = [IncidentOut(incident_id=r["incident_id"], start_utc=r["start_utc"], end_utc=r["end_utc"],
                         hosts=json.loads(r["hosts_json"]), event_ids=json.loads(r["event_ids_json"]),
                         max_risk_score=r["max_risk_score"], severity=r["severity"], review_status=r["review_status"]) for r in rows]
    return IncidentPage(items=items, page=page, page_size=page_size, total=total)


@app.get("/incidents/{incident_id}")
@app.get("/api/v1/incidents/{incident_id}", include_in_schema=False)
def get_incident(incident_id: str, user: dict = Depends(get_current_user)):
    init_db()
    with get_conn() as conn:
        _refresh_incidents(conn)
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        event_ids = json.loads(row["event_ids_json"])
        alerts = conn.execute("SELECT * FROM alerts WHERE event_id IN (" + ",".join("?" for _ in event_ids) + ")", event_ids).fetchall()
    return {"incident_id": row["incident_id"], "start_utc": row["start_utc"], "end_utc": row["end_utc"],
            "hosts": json.loads(row["hosts_json"]), "event_ids": event_ids, "max_risk_score": row["max_risk_score"],
            "severity": row["severity"], "review_status": row["review_status"], "alerts": [row_to_alert_out(a) for a in alerts]}


@app.get("/explanations/{event_id}")
@app.get("/api/v1/explanations/{event_id}", include_in_schema=False)
def get_explanation(event_id: str, lang: str = Query(default="en", pattern="^(en|tr)$"), user: dict = Depends(get_current_user)):
    init_db()
    with get_conn() as conn:
        row = conn.execute("SELECT explanation_json FROM alerts WHERE event_id = ?", (event_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Explanation target not found")
    explanation = json.loads(row["explanation_json"])
    return {"event_id": event_id, "requested_language": lang,
            "status": "ready" if explanation["language"] == lang else "translation_unavailable_in_skeleton",
            "explanation": explanation}


@app.post("/reports", status_code=201)
@app.post("/api/v1/reports", status_code=201, include_in_schema=False)
def generate_report(payload: ReportRequest, user: dict = Depends(require_admin)):
    init_db()
    from_utc, to_utc = _validated_range(payload.from_utc, payload.to_utc)
    clauses, params = [], []
    if from_utc:
        clauses.append("ts_utc >= ?")
        params.append(from_utc)
    if to_utc:
        clauses.append("ts_utc <= ?")
        params.append(to_utc)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with get_conn() as conn:
        count, high, ml, nlp = conn.execute(
            f"SELECT COUNT(*), SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END), "
            f"SUM(CASE WHEN route_path = 'ML' THEN 1 ELSE 0 END), SUM(CASE WHEN route_path = 'NLP' THEN 1 ELSE 0 END) FROM alerts{where}", params
        ).fetchone()
        summary = {"alert_count": count, "high_or_critical": high or 0, "ml_path_count": ml or 0, "nlp_path_count": nlp or 0,
                   "model_version": MODEL_VERSION, "filters": payload.model_dump(exclude_none=True)}
        if payload.report_type == "feedback":
            labels = conn.execute("SELECT label, COUNT(*) AS count FROM feedback WHERE is_current = 1 GROUP BY label").fetchall()
            summary["feedback_counts"] = {row["label"]: row["count"] for row in labels}
            summary["helpful_count"] = conn.execute("SELECT COUNT(*) FROM feedback WHERE is_current = 1 AND helpful = 1").fetchone()[0]
            summary["incorrect_evidence_count"] = conn.execute("SELECT COUNT(*) FROM feedback WHERE is_current = 1 AND incorrect_evidence = 1").fetchone()[0]
        elif payload.report_type == "correlation":
            _refresh_incidents(conn)
            incident_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            summary["incident_count"] = incident_count
            summary["alert_reduction_ratio"] = (count - incident_count) / count if count else 0
        report_id, now = "RPT-" + uuid.uuid4().hex[:10].upper(), _utc_now()
        summary_html = "".join(f"<li>{html.escape(str(key))}: {html.escape(str(value))}</li>" for key, value in summary.items() if key != "filters")
        body = (f"<!doctype html><html><head><meta charset='utf-8'><title>{payload.report_type.title()} report</title></head><body>"
                f"<h1>{payload.report_type.title()} report</h1><p>Generated: {now}</p>"
                f"<ul>{summary_html}</ul>"
                "<p>Running skeleton summary; trained-model evaluation metrics are not computed here.</p></body></html>")
        conn.execute("INSERT INTO reports VALUES (?, ?, 'ready', ?, ?, ?, ?)",
                     (report_id, payload.report_type, json.dumps(summary), body, user["user_id"], now))
    return {"report_id": report_id, "report_type": payload.report_type, "status": "ready", "summary": summary,
            "download_url": f"/reports/{report_id}/download?format=html", "created_at": now}


@app.get("/reports")
@app.get("/api/v1/reports", include_in_schema=False)
def list_reports(page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=1, le=100), user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        rows = conn.execute("SELECT report_id, report_type, status, summary_json, created_at FROM reports ORDER BY created_at DESC LIMIT ? OFFSET ?",
                            (page_size, (page - 1) * page_size)).fetchall()
    items = [{"report_id": r["report_id"], "report_type": r["report_type"], "status": r["status"],
              "summary": json.loads(r["summary_json"]), "created_at": r["created_at"],
              "download_url": f"/reports/{r['report_id']}/download?format=html"} for r in rows]
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@app.get("/reports/{report_id}")
@app.get("/api/v1/reports/{report_id}", include_in_schema=False)
def get_report(report_id: str, user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        row = conn.execute("SELECT report_id, report_type, status, summary_json, created_at FROM reports WHERE report_id = ?", (report_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"report_id": row["report_id"], "report_type": row["report_type"], "status": row["status"],
            "summary": json.loads(row["summary_json"]), "created_at": row["created_at"],
            "download_url": f"/reports/{report_id}/download?format=html"}


@app.get("/reports/{report_id}/download", response_class=HTMLResponse)
@app.get("/api/v1/reports/{report_id}/download", response_class=HTMLResponse, include_in_schema=False)
def download_report(report_id: str, format: str = Query(default="html", pattern="^html$"), user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        row = conn.execute("SELECT html_content FROM reports WHERE report_id = ?", (report_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Report not found")
    return HTMLResponse(row["html_content"], headers={"Content-Disposition": f"attachment; filename={report_id}.html"})


@app.get("/admin/feedback-summary")
@app.get("/api/v1/admin/feedback-summary", include_in_schema=False)
def feedback_summary(user: dict = Depends(require_admin)):
    with get_conn() as conn:
        rows = conn.execute("SELECT label, COUNT(*) AS count FROM feedback WHERE is_current = 1 GROUP BY label").fetchall()
        helpful = conn.execute("SELECT COUNT(*) FROM feedback WHERE is_current = 1 AND helpful = 1").fetchone()[0]
        incorrect = conn.execute("SELECT COUNT(*) FROM feedback WHERE is_current = 1 AND incorrect_evidence = 1").fetchone()[0]
    labels = {row["label"]: row["count"] for row in rows}
    return {"counts": labels, "helpful_count": helpful, "incorrect_evidence_count": incorrect,
            "precision_estimate": labels.get("true_positive", 0) / max(1, labels.get("true_positive", 0) + labels.get("false_positive", 0))}


@app.get("/admin/faithfulness/export")
@app.get("/api/v1/admin/faithfulness/export", include_in_schema=False)
@app.get("/admin/faithfulness/samples", include_in_schema=False)
@app.get("/api/v1/admin/faithfulness/samples", include_in_schema=False)
def faithfulness_samples(limit: int = Query(default=50, ge=1, le=200), user: dict = Depends(require_admin)):
    with get_conn() as conn:
        rows = conn.execute("SELECT event_id, ts_utc, host, explanation_json FROM alerts ORDER BY ts_utc DESC LIMIT ?", (limit,)).fetchall()
    return [{"event_id": row["event_id"], "ts_utc": row["ts_utc"], "host": row["host"],
             "explanation": json.loads(row["explanation_json"])} for row in rows]


@app.post("/admin/faithfulness/import", status_code=201)
@app.post("/api/v1/admin/faithfulness/import", status_code=201, include_in_schema=False)
@app.post("/admin/faithfulness/reviews", status_code=201, include_in_schema=False)
@app.post("/api/v1/admin/faithfulness/reviews", status_code=201, include_in_schema=False)
def submit_faithfulness_review(payload: FaithfulnessReviewIn, user: dict = Depends(require_admin)):
    review_id = uuid.uuid4().hex
    with get_conn() as conn:
        exists = conn.execute("SELECT 1 FROM alerts WHERE event_id = ?", (payload.event_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Alert not found")
        conn.execute("INSERT INTO explanation_reviews VALUES (?, ?, ?, ?, ?, ?)",
                     (review_id, payload.event_id, user["user_id"], int(payload.helpful), int(payload.incorrect_evidence), payload.notes))
    return {"review_id": review_id, "event_id": payload.event_id, "status": "recorded"}
