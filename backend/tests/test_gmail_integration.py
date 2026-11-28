"""Integration tests for Gmail email phishing detection via existing backend endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.main import app, reset_rate_limiter
from app.schemas.osint import OsintEnrichmentSummary

client = TestClient(app)


def _clean_osint_mock() -> OsintEnrichmentSummary:
    return OsintEnrichmentSummary(
        url=None,
        domain=None,
        observations=[],
        evidence=[],
        limitations=[],
        enabled_providers=[],
        overall_reputation_status="not_checked",
    )


def test_gmail_legitimate_email_no_urls() -> None:
    reset_rate_limiter()
    with patch("app.api.routes.enrich_target_osint", new=AsyncMock(return_value=_clean_osint_mock())):
        resp = client.post(
            "/api/investigate",
            json={
                "message": "Subject: Sprint Review\nFrom: alex@company.com\n\nHi team, reminder that our weekly sync starts at 3pm in Room B."
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["threat_classification"] == "low_risk_or_benign"
    assert body["risk_score"] < 30


def test_gmail_urgent_account_verification_and_otp_email() -> None:
    reset_rate_limiter()
    with patch("app.api.routes.enrich_target_osint", new=AsyncMock(return_value=_clean_osint_mock())):
        resp = client.post(
            "/api/investigate",
            json={
                "message": (
                    "Subject: URGENT Account Verification Required\n"
                    "From: security@sbi-alerts-verify.xyz\n\n"
                    "Your account is suspended. Enter your password, PIN, and OTP immediately."
                )
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] >= 55
    assert body["severity"] in {"high", "critical"}
    assert body["threat_classification"] in {"likely_phishing", "suspicious"}


def test_gmail_email_with_suspicious_url_and_missing_sender_subject() -> None:
    reset_rate_limiter()
    with patch("app.api.routes.enrich_target_osint", new=AsyncMock(return_value=_clean_osint_mock())):
        resp = client.post(
            "/api/investigate",
            json={
                "message": "Verify your KYC immediately at https://sbi-yono-kyc-update.xyz/login",
                "url": "https://sbi-yono-kyc-update.xyz/login",
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] >= 65
    assert body["threat_classification"] == "likely_phishing"
    assert body["suspected_brand"] == "SBI"


def test_gmail_multi_url_extraction_and_per_url_analysis() -> None:
    reset_rate_limiter()
    urls = [
        "https://www.youtube.com/",
        "https://sbi-yono-kyc-update.xyz/login",
    ]
    results = []
    for u in urls:
        r = client.post("/api/analyze/url", json={"url": u})
        assert r.status_code == 200
        results.append(r.json())

    assert results[0]["classification"] == "safe"
    assert results[1]["classification"] == "malicious"


def test_gmail_empty_email_rejected_cleanly() -> None:
    reset_rate_limiter()
    resp = client.post("/api/investigate", json={})
    assert resp.status_code == 422


def test_existing_extension_url_scan_with_cors_preserved() -> None:
    reset_rate_limiter()
    resp = client.post(
        "/api/analyze/url",
        json={"url": "https://www.youtube.com/"},
        headers={"Origin": f"chrome-extension://{'a' * 32}"},
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == f"chrome-extension://{'a' * 32}"
    assert resp.json()["classification"] == "safe"
    assert datetime.now(UTC).year >= 2026
