"""Smoke and contract alignment tests for Group 02 Running Skeleton API."""

import os
import tempfile

_TEST_DB = os.path.join(tempfile.gettempdir(), f"group02_test_{os.getpid()}.db")
os.environ["DATABASE_PATH"] = _TEST_DB

from fastapi.testclient import TestClient  # noqa: E402
from main import app  # noqa: E402

client = TestClient(app)


def _auth_headers(username: str, password: str) -> dict:
    login = client.post("/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_health_endpoint():
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"


def test_invalid_login_returns_generic_message():
    res = client.post("/auth/login", json={"username": "analyst", "password": "wrong-password"})
    assert res.status_code == 401
    assert res.json()["detail"] == "Invalid credentials"


def test_ingest_alert_returns_score_and_explanation():
    headers = _auth_headers("analyst", "analyst123")
    payload = {
        "host": "intranet-02",
        "source_tool": "Wazuh",
        "rule_description": "Multiple SSH login failures",
        "risk_score": 0.91,
    }
    res = client.post("/alerts", json=payload, headers=headers)
    assert res.status_code == 201
    data = res.json()
    assert data["route_path"] == "ML"
    assert data["explanation"]["verification_status"] == "verified"
    assert len(data["explanation"]["evidence"]) >= 1

    listing = client.get("/alerts?page=1&page_size=50", headers=headers)
    assert listing.status_code == 200
    assert any(item["event_id"] == data["event_id"] for item in listing.json()["items"])

    fb = client.post("/feedback", json={"event_id": data["event_id"], "verdict": "true_positive"}, headers=headers)
    assert fb.status_code == 200
    assert fb.json()["label"] == "true_positive"
    assert fb.json()["review_status"] == "true_positive"


def test_reports_generation_requires_admin():
    analyst_headers = _auth_headers("analyst", "analyst123")
    denied = client.post("/reports", json={"report_type": "performance"}, headers=analyst_headers)
    assert denied.status_code == 403

    admin_headers = _auth_headers("admin", "admin123")
    created = client.post("/reports", json={"report_type": "performance"}, headers=admin_headers)
    assert created.status_code == 201
    assert created.json()["status"] == "ready"


def test_preferences_patch_and_default_config():
    analyst_headers = _auth_headers("analyst", "analyst123")
    patched = client.patch(
        "/users/me/preferences",
        json={"lang_pref": "tr", "error_verbosity": "long"},
        headers=analyst_headers,
    )
    assert patched.status_code == 200
    assert patched.json() == {"lang_pref": "tr", "error_verbosity": "long"}

    admin_headers = _auth_headers("admin", "admin123")
    cfg = client.get("/admin/config", headers=admin_headers)
    assert cfg.status_code == 200
    assert cfg.json()["window_minutes"] == 15


def test_faithfulness_export_and_import_rbac():
    analyst_headers = _auth_headers("analyst", "analyst123")
    assert client.get("/admin/faithfulness/export", headers=analyst_headers).status_code == 403

    admin_headers = _auth_headers("admin", "admin123")
    exported = client.get("/admin/faithfulness/export?limit=5", headers=admin_headers)
    assert exported.status_code == 200
    samples = exported.json()
    assert len(samples) >= 1

    imported = client.post(
        "/admin/faithfulness/import",
        json={"event_id": samples[0]["event_id"], "helpful": True, "incorrect_evidence": False, "notes": "Verified"},
        headers=admin_headers,
    )
    assert imported.status_code == 201
    assert imported.json()["status"] == "recorded"
