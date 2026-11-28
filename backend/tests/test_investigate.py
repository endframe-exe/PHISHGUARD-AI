"""Tests for Unified Threat Intelligence routes: investigate, incidents, history, dashboard, PDF."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app.main import app
from app.services.attack_chain import correlate_attack_chain
from app.services.explainer import (
    REQUIRED_EXPLANATION_KEYS,
    generate_threat_explanation,
)
from app.services.scan_repository import ScanRepository

client = TestClient(app)


@pytest.fixture(autouse=True)
def _clean_env_and_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure deterministic offline test isolation without touching live MySQL or APIs."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    test_repo = ScanRepository(
        engine=create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    )
    monkeypatch.setattr("app.api.routes.get_scan_repository", lambda: test_repo)


def test_investigate_full_phishing_chain_and_get_incident() -> None:
    secret_message = (
        "URGENT ACTION REQUIRED: Your PayPal account suspended. "
        "Verify your password and OTP immediately at https://paypal-verify-login.xyz/auth "
        "SECRET_PII_TOKEN_DO_NOT_STORE"
    )
    secret_visible = (
        "PayPal Security Center - Sign in to your account within 24 hours "
        "and confirm your password. VISIBLE_SECRET_TEXT_DO_NOT_STORE"
    )

    resp = client.post(
        "/api/investigate",
        json={
            "url": "https://paypal-verify-login.xyz/auth",
            "message": secret_message,
            "visible_text": secret_visible,
            "qr_payload": "https://paypal-verify-login.xyz/auth",
            "ocr_text": "PayPal KYC Urgent Verification",
        },
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["incident_id"].startswith("inc_")
    assert isinstance(body["risk_score"], int)
    assert 65 <= body["risk_score"] <= 100
    assert body["severity"] in {"high", "critical"}
    assert body["confidence_level"] in {"low", "medium", "high"}
    assert 0.0 <= body["confidence_score"] <= 1.0
    assert body["suspected_brand"] == "PayPal"
    assert len(body["evidence"]) >= 4

    evidence_ids = set()
    for ev in body["evidence"]:
        assert set(ev.keys()) == {"id", "source", "category", "detail", "weight", "indicator_only"}
        assert ev["id"].startswith("ev_")
        assert 0.0 <= ev["weight"] <= 1.0
        assert "SECRET_PII_TOKEN_DO_NOT_STORE" not in ev["detail"]
        assert "VISIBLE_SECRET_TEXT_DO_NOT_STORE" not in ev["detail"]
        evidence_ids.add(ev["id"])

    intent = body["attacker_intent"]
    assert intent["primary_objective"] in {"credential_harvesting", "otp_capture"}
    assert intent["label"] == "hypothesis_not_proof"
    assert set(intent["supporting_evidence_ids"]).issubset(evidence_ids)
    assert "hypothesis" in intent["disclaimer"].lower()
    assert isinstance(body["limitations"], list) and len(body["limitations"]) >= 1

    # AttackGraph checks
    graph = body["attack_graph"]
    assert len(graph["nodes"]) >= 4
    assert len(graph["edges"]) >= 3
    node_ids = {n["id"] for n in graph["nodes"]}
    for edge in graph["edges"]:
        assert edge["source"] in node_ids
        assert edge["target"] in node_ids
        assert set(edge["evidence_ids"]).issubset(evidence_ids)

    # Explanation checks (rule fallback when GEMINI_API_KEY missing)
    explanation = body["explanation"]
    for key in REQUIRED_EXPLANATION_KEYS:
        assert isinstance(explanation[key], str) and explanation[key].strip()
    assert explanation["generation_mode"] == "rule_fallback"

    # Raw PII must never appear in persisted/returned report
    assert "SECRET_PII_TOKEN_DO_NOT_STORE" not in json.dumps(body)
    assert "VISIBLE_SECRET_TEXT_DO_NOT_STORE" not in json.dumps(body)

    # GET /api/incidents/{incident_id} retrieval
    get_resp = client.get(f"/api/incidents/{body['incident_id']}")
    assert get_resp.status_code == 200
    retrieved = get_resp.json()
    assert retrieved["incident_id"] == body["incident_id"]
    assert retrieved["risk_score"] == body["risk_score"]
    assert retrieved["explanation"]["headline"] == explanation["headline"]


def test_investigate_url_only_punycode_brand_impersonation() -> None:
    resp = client.post(
        "/api/investigate",
        json={"url": "https://xn--80ak6aa92e.com/login"},
    )
    assert resp.status_code == 200
    body = resp.json()
    categories = {ev["category"] for ev in body["evidence"]}
    assert "idn_punycode" in categories
    assert body["suspected_brand"] == "Apple"
    assert body["risk_score"] >= 50


def test_investigate_official_brand_url_no_false_impersonation() -> None:
    resp = client.post(
        "/api/investigate",
        json={
            "url": "https://www.paypal.com/signin",
            "message": "Log in to PayPal to view your monthly statement.",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    categories = {ev["category"] for ev in body["evidence"]}
    assert "brand_subdomain_spoofing" not in categories
    assert "brand_typosquatting" not in categories
    assert body["risk_score"] < 20


def test_investigate_benign_url_low_risk() -> None:
    resp = client.post(
        "/api/investigate",
        json={"url": "https://example.com/about"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] == 0
    assert body["severity"] == "low"
    assert body["evidence"] == []
    assert body["attacker_intent"]["primary_objective"] == "undetermined_or_benign"


def test_investigate_message_only_with_embedded_url() -> None:
    resp = client.post(
        "/api/investigate",
        json={
            "message": (
                "Final notice: overdue invoice must be settled via wire transfer today "
                "at https://billing-support-portal.xyz/pay"
            )
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["attacker_intent"]["primary_objective"] == "financial_or_payment_fraud"


def test_investigate_validation_errors() -> None:
    assert client.post("/api/investigate", json={}).status_code == 422
    assert (
        client.post(
            "/api/investigate",
            json={"url": "   ", "message": "", "visible_text": None},
        ).status_code
        == 422
    )
    assert client.post("/api/investigate", json={"url": "ftp://example.com/a"}).status_code == 422


def test_get_incident_not_found() -> None:
    assert client.get("/api/incidents/inc_does_not_exist").status_code == 404


def test_analyze_message_endpoint() -> None:
    resp = client.post(
        "/api/analyze/message",
        json={"message": "Urgent: enter your OTP immediately at https://bad-portal.xyz/auth"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["features"]["urgency_detected"] is True
    assert body["features"]["credential_request_detected"] is True
    assert body["features"]["embedded_urls"] == ["https://bad-portal.xyz/auth"]


def test_history_delete_guest_vs_authenticated_and_dashboard_summary() -> None:
    # 1. Guest temporary scan
    guest_inv = client.post(
        "/api/investigate",
        json={"url": "https://example.com/safe"},
    )
    assert guest_inv.status_code == 200

    # 2. Authenticated user phishing scan
    user_inv = client.post(
        "/api/investigate",
        headers={"X-User-Id": "user_alice"},
        json={
            "url": "https://sbi-login-check.xyz/kyc",
            "message": "Urgent: SBI account suspended. Enter password immediately.",
        },
    )
    assert user_inv.status_code == 200

    # Dashboard summary reflects both scans
    dash = client.get("/api/dashboard/summary")
    assert dash.status_code == 200
    dash_body = dash.json()
    assert dash_body["total_scans"] == 2
    assert dash_body["threats_detected"] >= 1
    assert set(dash_body["risk_distribution"].keys()) == {"low", "medium", "high", "critical"}
    assert len(dash_body["recent_activity"]) == 2

    # User history filtered by X-User-Id
    alice_hist = client.get("/api/history", headers={"X-User-Id": "user_alice"})
    assert alice_hist.status_code == 200
    assert alice_hist.json()["count"] == 1
    alice_scan_id = alice_hist.json()["items"][0]["scan_id"]

    # Another user cannot delete Alice's scan (403)
    bob_del = client.delete(
        f"/api/history/{alice_scan_id}",
        headers={"X-User-Id": "user_bob"},
    )
    assert bob_del.status_code == 403

    # Alice can delete her own scan
    alice_del = client.delete(
        f"/api/history/{alice_scan_id}",
        headers={"X-User-Id": "user_alice"},
    )
    assert alice_del.status_code == 200
    assert alice_del.json()["deleted"] is True

    # Guest scan can be deleted without X-User-Id
    all_hist = client.get("/api/history")
    guest_scan_id = all_hist.json()["items"][0]["scan_id"]
    guest_del = client.delete(f"/api/history/{guest_scan_id}")
    assert guest_del.status_code == 200
    assert client.delete("/api/history/scan_missing").status_code == 404


def test_download_report_pdf_streaming() -> None:
    inv = client.post(
        "/api/investigate",
        json={
            "url": "https://paypal-verify-login.xyz/auth",
            "message": "Urgent PayPal alert: verify your password now.",
        },
    )
    assert inv.status_code == 200
    incident_id = inv.json()["incident_id"]

    pdf_resp = client.get(f"/api/reports/{incident_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert "attachment" in pdf_resp.headers.get("content-disposition", "").lower()
    assert pdf_resp.content.startswith(b"%PDF-")

    assert client.get("/api/reports/inc_missing/pdf").status_code == 404


def test_attack_chain_standalone_plain_dicts() -> None:
    result = correlate_attack_chain(
        url="https://secure-microsoft-support.com/oauth",
        message="Microsoft security alert: verify your identity immediately.",
        visible_text="Enter your password to keep Microsoft 365 access active.",
    )
    data = result.to_dict()
    assert "Microsoft" in data["detected_brands"]
    assert "message_urgency" in data["urgency_signals"]
    assert len(data["attack_graph"]["nodes"]) >= 4
    assert len(data["attack_graph"]["edges"]) >= 3
    assert data["attacker_intent"]["primary_objective"] == "credential_harvesting"


def test_gemini_explainer_success_and_failure_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample_assessment = {
        "risk_score": 78,
        "confidence": {"level": "high", "score": 0.84},
        "evidence": [
            {
                "id": "ev_abc123",
                "source": "attack_chain_correlator",
                "category": "brand_impersonation",
                "detail": "URL exhibits potential PayPal brand impersonation.",
                "weight": 0.78,
            }
        ],
        "attacker_intent": {
            "primary_objective": "credential_harvesting",
            "supporting_evidence_ids": ["ev_abc123"],
            "disclaimer": "Analytical hypothesis inferred from static indicators.",
        },
        "limitations": ["Static analysis only."],
    }

    class _FakeGeminiResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "headline": "PayPal brand impersonation detected [ev_abc123]",
                                            "narrative": "Evidence ev_abc123 shows PayPal impersonation.",
                                            "attacker_intent_hypothesis": "Credential harvesting hypothesis based on ev_abc123.",
                                            "recommended_action": "Do not enter credentials; visit paypal.com directly.",
                                            "confidence_note": "High confidence (0.84); static analysis only.",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            }

    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: _FakeGeminiResponse())

    gemini_result = generate_threat_explanation(sample_assessment)
    assert gemini_result["generation_mode"] == "gemini"
    assert "ev_abc123" in gemini_result["headline"]

    def _fail_post(*args: Any, **kwargs: Any) -> Any:
        raise httpx.ConnectTimeout("simulated timeout")

    monkeypatch.setattr(httpx, "post", _fail_post)
    fallback_result = generate_threat_explanation(sample_assessment)
    assert fallback_result["generation_mode"] == "rule_fallback"
    for key in REQUIRED_EXPLANATION_KEYS:
        assert fallback_result[key]


def test_cors_allows_chrome_extension_and_localhost() -> None:
    ext_resp = client.options(
        "/api/investigate",
        headers={
            "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ext_resp.status_code == 200
    assert (
        ext_resp.headers.get("access-control-allow-origin")
        == "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    )

    local_resp = client.options(
        "/api/investigate",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert local_resp.status_code == 200
    assert local_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_openapi_includes_all_required_routes() -> None:
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    assert "/api/health" in paths and "get" in paths["/api/health"]
    assert "/api/analyze/url" in paths and "post" in paths["/api/analyze/url"]
    assert "/api/analyze/message" in paths and "post" in paths["/api/analyze/message"]
    assert "/api/analyze/qr" in paths and "post" in paths["/api/analyze/qr"]
    assert "/api/analyze/screenshot" in paths and "post" in paths["/api/analyze/screenshot"]
    assert "/api/investigate" in paths and "post" in paths["/api/investigate"]
    assert "/api/incidents/{incident_id}" in paths and "get" in paths["/api/incidents/{incident_id}"]
    assert "/api/history" in paths and "get" in paths["/api/history"]
    assert "/api/history/{scan_id}" in paths and "delete" in paths["/api/history/{scan_id}"]
    assert "/api/dashboard/summary" in paths and "get" in paths["/api/dashboard/summary"]
    assert "/api/reports/{incident_id}/pdf" in paths and "get" in paths["/api/reports/{incident_id}/pdf"]
