"""Integration tests for FastAPI backend endpoints, batch scanning, and history."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ADMIN_API_KEY", "test-admin-secret-key")
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_securescan.db")

from backend.app.database.session import Base, engine
from backend.app.main import app
from backend.app.security.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def clean_db_and_rate_limiter():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    rate_limiter.reset()
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    db_file = Path("test_securescan.db")
    if db_file.exists():
        db_file.unlink(missing_ok=True)


def test_health_ready_version_and_system_metrics() -> None:
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "healthy"

        ready = client.get("/api/ready")
        assert ready.status_code == 200
        assert ready.json()["ready"] is True
        assert ready.json()["model_loaded"] is True

        version = client.get("/api/version")
        assert version.status_code == 200
        assert version.json()["model_version"] is not None

        metrics = client.get("/api/system/metrics")
        assert metrics.status_code == 200
        data = metrics.json()
        assert data["model_available"] is True
        assert data["memory_total_mb"] > 0


def test_single_scan_persists_redacted_history_and_analytics() -> None:
    with TestClient(app) as client:
        resp = client.post(
            "/api/scan",
            json={"url": "https://user:secretpw@example.com/reset?token=xyz999#frag"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert 0.0 <= body["risk_score"] <= 100.0
        assert body["classification"] in {
            "Likely legitimate",
            "Suspicious or uncertain",
            "Likely phishing",
        }
        assert "secretpw" not in body["redacted_url"]
        assert "xyz999" not in body["redacted_url"]
        assert "frag" not in body["redacted_url"]

        hist = client.get("/api/history")
        assert hist.status_code == 200
        assert hist.json()["total"] == 1
        assert "secretpw" not in hist.json()["items"][0]["redacted_url"]

        analytics = client.get("/api/analytics")
        assert analytics.status_code == 200
        assert analytics.json()["total_scans"] == 1


def test_batch_csv_scan_and_error_handling() -> None:
    csv_payload = (
        "url\n"
        "https://example.com/docs\n"
        "http://198.51.100.12/paypal/login?verify=1\n"
        "javascript:alert(1)\n"
    )
    with TestClient(app) as client:
        resp = client.post(
            "/api/scan/batch",
            files={"file": ("urls.csv", csv_payload.encode("utf-8"), "text/csv")},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["summary"]["total_rows"] == 3
        assert data["summary"]["processed_rows"] == 2
        assert data["summary"]["error_rows"] == 1
        assert data["results"][2]["error"] is not None


def test_models_and_devops_endpoints() -> None:
    with TestClient(app) as client:
        models = client.get("/api/models")
        assert models.status_code == 200
        assert models.json()["active_model_version"] is not None

        active = client.get("/api/models/active")
        assert active.status_code == 200
        assert active.json()["loaded"] is True

        metrics = client.get("/api/models/metrics")
        assert metrics.status_code == 200
        assert len(metrics.json()["models"]) == 4

        sec = client.get("/api/security")
        assert sec.status_code == 200
        assert len(sec.json()["checks"]) == 5

        pipes = client.get("/api/pipelines")
        assert pipes.status_code == 200
        assert "stages" in pipes.json()
