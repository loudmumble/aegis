"""Phase G tests: FastAPI TestClient coverage for web.py routes, auth, ECS/CEF normalization, and UI controls."""

from fastapi.testclient import TestClient

from aegis.web import (
    _ALERTS,
    _ANALYSES,
    _WEB_UI,
    create_app,
    normalize_alert_line,
)


def test_normalize_ecs_and_cef_lines():
    ecs = normalize_alert_line(
        '{"@timestamp":"2026-12-05T00:00:00Z","ecs":{"version":"8.11.0"},'
        '"rule":{"name":"ECS Rule","description":"desc"},"network":{"flow":"10.0.0.1:1->10.0.0.2:443"},'
        '"aegis":{"severity":"critical","evidence":["ev1"]}}'
    )
    assert ecs is not None
    assert ecs["title"] == "ECS Rule"
    assert ecs["severity"] == "critical"
    assert ecs["flow"] == "10.0.0.1:1->10.0.0.2:443"

    cef = normalize_alert_line(r"CEF:0|Aegis|BehavioralIDS|0.3.0|AEGIS-1|CEF\|Title|8|externalId=AEGIS-1 msg=detected")
    assert cef is not None
    assert cef["title"] == "CEF|Title"
    assert cef["severity"] == "high"


def test_fastapi_routes_and_post_ingestion(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_API_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    _ALERTS.clear()
    _ANALYSES.clear()
    client = TestClient(create_app())

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.headers["x-content-type-options"] == "nosniff"
    assert r_root.headers["x-frame-options"] == "DENY"
    for token in ("authBar", "alertSearch", "ruleSearch", "exportJsonBtn", "connStatus", "connectSSE"):
        assert token in r_root.text

    r_health = client.get("/health")
    assert r_health.status_code == 200 and r_health.json()["version"] == "0.3.0"

    r_post_a = client.post("/api/alerts", json={"title": "Test Alert", "severity": "high", "description": "d"})
    assert r_post_a.status_code == 201

    r_post_an = client.post("/api/analyses", json={"target": "test.pcap", "status": "completed", "flows_extracted": 2})
    assert r_post_an.status_code == 201

    assert client.get("/api/alerts").json()["count"] == 1
    assert client.get("/api/analyses").json()["count"] == 1
    assert client.get("/api/rules").json()["count"] >= 10
    assert client.get("/api/stats").json()["total_analyses"] == 1
    assert "aegis_alerts_total" in client.get("/metrics").text

    _ALERTS.clear()
    _ANALYSES.clear()


def test_fastapi_bearer_auth_enforced(monkeypatch):
    monkeypatch.setenv("AEGIS_API_TOKEN", "top-secret")
    client = TestClient(create_app())

    assert client.get("/health").status_code == 200
    assert client.get("/api/alerts").status_code == 401
    assert client.post("/api/analyses", json={"target": "x"}).status_code == 401
    assert client.get("/api/alerts", headers={"Authorization": "Bearer top-secret"}).status_code == 200
