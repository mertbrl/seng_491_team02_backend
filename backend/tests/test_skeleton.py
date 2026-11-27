"""Smoke tests for Group 02 Running Skeleton API."""

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_health_endpoint():
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"


def test_ingest_alert_returns_score_and_explanation():
    login = client.post("/auth/login", json={"username": "analyst", "password": "analyst123"})
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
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
    assert fb.json()["review_status"] == "true_positive"
