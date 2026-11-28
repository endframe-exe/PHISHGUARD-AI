"""Security tests: CORS, rate limiting, secret/PII log redaction, and zero-SSRF."""

from __future__ import annotations

import logging
import urllib.request

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app.main import _get_allowed_origins, app, reset_rate_limiter
from app.services.scan_repository import ScanRepository

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_limiter(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limiter()
    test_repo = ScanRepository(
        engine=create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    )
    monkeypatch.setattr("app.api.routes.get_scan_repository", lambda: test_repo)


def test_cors_origins_include_vercel_localhost_and_chrome_extension(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FRONTEND_ORIGIN", "https://phishguard-demo.vercel.app/")
    origins = _get_allowed_origins()
    assert "http://localhost:5173" in origins
    assert "https://phishguard-demo.vercel.app" in origins

    ext_preflight = client.options(
        "/api/investigate",
        headers={
            "Origin": "chrome-extension://mnopqrabcdefghijklmnopabcdefghij",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ext_preflight.status_code == 200
    assert (
        ext_preflight.headers.get("access-control-allow-origin")
        == "chrome-extension://mnopqrabcdefghijklmnopabcdefghij"
    )

    evil_preflight = client.options(
        "/api/investigate",
        headers={
            "Origin": "https://untrusted-origin.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert evil_preflight.headers.get("access-control-allow-origin") is None


def test_rate_limiting_protects_scan_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")

    for _ in range(3):
        ok_resp = client.post("/api/analyze/url", json={"url": "https://example.com"})
        assert ok_resp.status_code == 200

    blocked = client.post("/api/analyze/url", json={"url": "https://example.com"})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    # Health endpoint remains accessible
    assert client.get("/api/health").status_code == 200


def test_logging_never_leaks_secrets_or_raw_user_text(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary_msg = "CANARY_RAW_USER_MESSAGE_SECRET_9911"
    canary_vis = "CANARY_RAW_VISIBLE_TEXT_SECRET_8822"
    canary_vt_key = "CANARY_VT_API_KEY_7733"
    canary_gemini_key = "CANARY_GEMINI_KEY_6644"
    canary_db_pw = "CANARY_MYSQL_PASSWORD_5555"

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", canary_vt_key)
    monkeypatch.setenv("GEMINI_API_KEY", canary_gemini_key)
    monkeypatch.setenv("MYSQL_PASSWORD", canary_db_pw)

    def _fail_post(*args: object, **kwargs: object) -> None:
        raise httpx.ConnectTimeout("simulated timeout")

    monkeypatch.setattr(httpx, "post", _fail_post)

    async def _fail_vt_get(*args: object, **kwargs: object) -> None:
        raise httpx.ConnectTimeout("simulated vt timeout")

    monkeypatch.setattr(httpx.AsyncClient, "get", _fail_vt_get)

    with caplog.at_level(logging.DEBUG):
        resp = client.post(
            "/api/investigate",
            json={
                "url": "https://paypal-verify-login.xyz/auth",
                "message": canary_msg,
                "visible_text": canary_vis,
            },
        )
    assert resp.status_code == 200

    logs_blob = "\n".join(rec.getMessage() for rec in caplog.records)
    for secret in (canary_msg, canary_vis, canary_vt_key, canary_gemini_key, canary_db_pw):
        assert secret not in logs_blob


def test_zero_ssrf_to_user_supplied_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")

    requested_urls: list[str] = []

    def _track_http(self, method: str, url: object, *args: object, **kwargs: object):
        requested_urls.append(str(url))
        raise AssertionError(f"Unexpected outbound HTTP call to {url}")

    monkeypatch.setattr(urllib.request, "urlopen", lambda u, *a, **kw: requested_urls.append(str(u)))
    monkeypatch.setattr(httpx.AsyncClient, "request", _track_http)

    # Use internal SSRF target URL (metadata IP) — must only be inspected statically, never fetched
    resp = client.post(
        "/api/investigate",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert resp.status_code == 200
    assert requested_urls == []
    assert any(ev["category"] == "ip_hostname" for ev in resp.json()["evidence"])
