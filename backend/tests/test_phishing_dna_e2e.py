"""End-to-end validation for PhishingDNA Unified Threat Investigation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.main import app, reset_rate_limiter
from app.schemas.osint import OsintEnrichmentSummary, OsintObservation
from app.schemas.threat import EvidenceItem
from app.services.risk_engine import compute_risk_assessment


def test_phishing_dna_complete_phishing_lifecycle_and_pdf() -> None:
    reset_rate_limiter()
    client = TestClient(app)

    now = datetime.now(UTC)
    recent_reg = (now - timedelta(days=3)).isoformat()
    osint_ev = EvidenceItem(
        id="ev_osint_rdap_new",
        source="osint",
        category="rdap_newly_registered_domain",
        detail="RDAP indicates domain 'sbi-yono-kyc-update.xyz' was registered 3 day(s) ago.",
        weight=0.28,
        indicator_only=True,
    )
    urlhaus_ev = EvidenceItem(
        id="ev_osint_urlhaus_hit",
        source="osint",
        category="urlhaus_threat_match",
        detail="URLhaus passive feed matched URL (threat: phishing).",
        weight=0.72,
        indicator_only=True,
    )
    mock_osint = OsintEnrichmentSummary(
        url="https://sbi-yono-kyc-update.xyz/login",
        domain="sbi-yono-kyc-update.xyz",
        observations=[
            OsintObservation(
                provider="rdap",
                indicator="sbi-yono-kyc-update.xyz",
                value={"creation_date": recent_reg, "domain_age_days": 3, "newly_registered": True},
                source="osint_rdap",
                observation_timestamp=now.isoformat(),
                status="matched",
                confidence=0.85,
                limitations=["Recent registration is a risk indicator, never automatic proof."],
            ),
            OsintObservation(
                provider="dns",
                indicator="sbi-yono-kyc-update.xyz",
                value={"A": ["203.0.113.45"], "MX": [], "NS": ["ns1.bad-host.xyz"]},
                source="osint_dns",
                observation_timestamp=now.isoformat(),
                status="matched",
                confidence=0.9,
                limitations=[],
            ),
            OsintObservation(
                provider="urlhaus",
                indicator="https://sbi-yono-kyc-update.xyz/login",
                value={"threat": "phishing", "url_status": "online"},
                source="osint_urlhaus",
                observation_timestamp=now.isoformat(),
                status="matched",
                confidence=0.92,
                limitations=[],
            ),
        ],
        evidence=[osint_ev, urlhaus_ev],
        limitations=["Recent registration is a risk indicator, never automatic proof."],
        enabled_providers=["rdap", "dns", "urlhaus"],
        overall_reputation_status="available",
    )

    with patch("app.api.routes.enrich_target_osint", new=AsyncMock(return_value=mock_osint)):
        resp = client.post(
            "/api/investigate",
            json={
                "message": (
                    "URGENT: Your SBI YONO account is suspended. Verify your KYC and OTP "
                    "immediately at https://sbi-yono-kyc-update.xyz/login"
                )
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] >= 65
    assert body["severity"] in {"high", "critical"}
    assert body["threat_classification"] == "likely_phishing"
    assert body["evidence_quality"] == "high"
    assert body["executive_summary"]
    assert body["attacker_intent"]["label"] == "hypothesis_not_proof"
    assert body["attacker_intent"]["primary_objective"] in {
        "otp_capture",
        "credential_harvesting",
        "trust_exploitation",
    }
    assert "message_phishing_probability" in body["model_probabilities"]
    assert "url_phishing_probability" in body["model_probabilities"]
    assert len(body["osint_findings"]) == 3
    assert "osint:rdap" in body["source_provenance"]
    assert "risk_engine" in body["source_provenance"]

    node_ids = {n["id"] for n in body["attack_graph"]["nodes"]}
    assert "node_osint_intelligence" in node_ids
    assert len(body["attack_graph"]["edges"]) >= 2

    inc_id = body["incident_id"]
    get_resp = client.get(f"/api/incidents/{inc_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["incident_id"] == inc_id

    pdf_resp = client.get(f"/api/reports/{inc_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"].startswith("application/pdf")
    assert pdf_resp.content.startswith(b"%PDF")


def test_phishing_dna_legitimate_example_no_false_positives() -> None:
    reset_rate_limiter()
    client = TestClient(app)

    now = datetime.now(UTC)
    mock_osint = OsintEnrichmentSummary(
        url="https://docs.python.org/3/library/json.html",
        domain="python.org",
        observations=[
            OsintObservation(
                provider="rdap",
                indicator="python.org",
                value={"domain_age_days": 9500, "newly_registered": False},
                source="osint_rdap",
                observation_timestamp=now.isoformat(),
                status="no_match",
                confidence=0.9,
                limitations=[],
            ),
            OsintObservation(
                provider="urlhaus",
                indicator="https://docs.python.org/3/library/json.html",
                value={"query_status": "no_results"},
                source="osint_urlhaus",
                observation_timestamp=now.isoformat(),
                status="no_match",
                confidence=0.85,
                limitations=[],
            ),
        ],
        evidence=[],
        limitations=[],
        enabled_providers=["rdap", "urlhaus"],
        overall_reputation_status="available",
    )

    with patch("app.api.routes.enrich_target_osint", new=AsyncMock(return_value=mock_osint)):
        resp = client.post(
            "/api/investigate",
            json={
                "message": "Hi team, please review the official docs at https://docs.python.org/3/library/json.html"
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] < 20
    assert body["severity"] == "low"
    assert body["threat_classification"] == "low_risk_or_benign"
    assert body["suspected_brand"] is None
    node_ids = {n["id"] for n in body["attack_graph"]["nodes"]}
    assert "node_osint_intelligence" not in node_ids


def test_risk_engine_prevents_double_counting() -> None:
    single = [
        EvidenceItem(
            id="ev_1",
            source="message",
            category="urgency_language",
            detail="Urgent wording.",
            weight=0.30,
            indicator_only=True,
        )
    ]
    duplicated = [
        *single,
        EvidenceItem(
            id="ev_2",
            source="message",
            category="urgency_language",
            detail="Duplicate urgency wording from another stage.",
            weight=0.30,
            indicator_only=True,
        ),
    ]
    res_single = compute_risk_assessment(single, checked_channels=["message"])
    res_dup = compute_risk_assessment(duplicated, checked_channels=["message"])
    assert res_single.risk_score == res_dup.risk_score
    assert res_single.confidence_score == res_dup.confidence_score
