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
    payload = {
        "host": "intranet-02",
        "source_tool": "Wazuh",
        "rule_description": "Multiple SSH login failures",
        "risk_score": 0.91,
    }
    res = client.post("/api/v1/alerts", json=payload)
    assert res.status_code == 201
    data = res.json()
    assert data["route_path"] == "ML"
    assert data["explanation"]["verification_status"] == "verified"
    assert len(data["explanation"]["evidence"]) >= 1

    fb = client.post("/api/v1/feedback", json={"event_id": data["event_id"], "verdict": "true_positive"})
    assert fb.status_code == 200
    assert fb.json()["review_status"] == "true_positive"
