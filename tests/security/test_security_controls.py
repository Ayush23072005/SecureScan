"""Security tests for headers, input limits, rate limiting, CSV neutralization, and admin auth."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ADMIN_API_KEY", "test-admin-secret-key")
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_securescan.db")

from backend.app.config import get_settings
from backend.app.database.session import Base, engine
from backend.app.main import app
from backend.app.security.rate_limit import rate_limiter
from backend.app.security.validators import sanitize_csv_cell


@pytest.fixture(autouse=True)
def reset_state():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    rate_limiter.reset()
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    db_file = Path("test_securescan.db")
    if db_file.exists():
        db_file.unlink(missing_ok=True)


def test_security_headers_present() -> None:
    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers
        assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_rejects_invalid_and_oversized_urls() -> None:
    with TestClient(app) as client:
        for bad_url in [
            "",
            "   ",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://bad url.com",
        ]:
            resp = client.post("/api/scan", json={"url": bad_url})
            assert resp.status_code == 422

        too_long = "https://example.com/" + ("a" * 2100)
        resp = client.post("/api/scan", json={"url": too_long})
        assert resp.status_code == 422


def test_admin_auth_protects_settings_and_history_delete() -> None:
    with TestClient(app) as client:
        scan = client.post("/api/scan", json={"url": "https://example.com/check"})
        record_id = scan.json()["id"]

        # Unauthenticated deletion must fail
        del_unauth = client.delete(f"/api/history/{record_id}")
        assert del_unauth.status_code == 401

        # Wrong key must fail
        del_wrong = client.delete(
            f"/api/history/{record_id}",
            headers={"X-Admin-Key": "wrong-key"},
        )
        assert del_wrong.status_code == 401

        # Valid admin key succeeds
        admin_key = get_settings().admin_api_key
        del_ok = client.delete(
            f"/api/history/{record_id}",
            headers={"X-Admin-Key": admin_key},
        )
        assert del_ok.status_code == 200

        # Settings update requires admin key
        put_unauth = client.put(
            "/api/settings",
            json={
                "phishing_threshold": 0.75,
                "uncertainty_threshold": 0.45,
                "history_retention_days": 30,
            },
        )
        assert put_unauth.status_code == 401

        put_ok = client.put(
            "/api/settings",
            headers={"X-Admin-Key": admin_key},
            json={
                "phishing_threshold": 0.75,
                "uncertainty_threshold": 0.45,
                "history_retention_days": 30,
            },
        )
        assert put_ok.status_code == 200
        assert put_ok.json()["phishing_threshold"] == 0.75


def test_csv_formula_injection_neutralization() -> None:
    assert sanitize_csv_cell("=CMD('calc')") == "'=CMD('calc')"
    assert sanitize_csv_cell("+SUM(1,2)") == "'+SUM(1,2)"
    assert sanitize_csv_cell("-1+1") == "'-1+1"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("https://example.com") == "https://example.com"


def test_rate_limiting_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "rate_limit_requests", 3)
    monkeypatch.setattr(settings, "rate_limit_window_seconds", 60)

    with TestClient(app) as client:
        for _ in range(3):
            r = client.post("/api/scan", json={"url": "https://example.com", "persist": False})
            assert r.status_code == 200
        blocked = client.post("/api/scan", json={"url": "https://example.com", "persist": False})
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_scan_never_makes_outgoing_network_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def fail_connect(*args, **kwargs):
        raise AssertionError("Outbound network connection attempted during URL scan!")

    def fail_dns(*args, **kwargs):
        raise AssertionError("Outbound DNS resolution attempted during URL scan!")

    with TestClient(app) as client:
        monkeypatch.setattr(socket.socket, "connect", fail_connect)
        monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
        resp = client.post(
            "/api/scan",
            json={"url": "https://login-verify.example.invalid/auth", "persist": False},
        )
        assert resp.status_code == 200


def test_rejects_file_vbscript_control_chars_and_oversized_body() -> None:
    with TestClient(app) as client:
        for bad_url in [
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
            "https://example.com/\x00null",
        ]:
            resp = client.post("/api/scan", json={"url": bad_url})
            assert resp.status_code == 422

        oversized_json = '{"url":"https://example.com/' + ("a" * 1_100_000) + '"}'
        too_big = client.post(
            "/api/scan",
            content=oversized_json,
            headers={"Content-Type": "application/json"},
        )
        assert too_big.status_code == 413


def test_history_redaction_and_http_csv_export_sanitization() -> None:
    with TestClient(app) as client:
        secret_url = "https://alice:TopSecret99@portal.example.com/reset?token=tok123#frag"
        scan_resp = client.post("/api/scan", json={"url": secret_url, "persist": True})
        assert scan_resp.status_code == 200
        assert scan_resp.headers.get("Cache-Control") == "no-store"

        history_resp = client.get("/api/history")
        assert history_resp.status_code == 200
        stored = history_resp.json()["items"][0]["redacted_url"]
        assert "TopSecret99" not in stored
        assert "tok123" not in stored
        assert "#frag" not in stored
        assert "[REDACTED]" in stored

        export_resp = client.get("/api/history/export")
        assert export_resp.status_code == 200
        assert "text/csv" in export_resp.headers.get("Content-Type", "")
