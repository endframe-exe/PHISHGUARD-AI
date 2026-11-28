"""Unit tests for deterministic risk and confidence scoring in app/services/risk_engine.py."""

from __future__ import annotations

from app.schemas.threat import EvidenceItem
from app.services.risk_engine import MAX_ML_ONLY_RISK_SCORE, compute_risk_assessment


def test_empty_evidence_returns_zero_risk_and_limitations() -> None:
    res = compute_risk_assessment(
        [],
        checked_channels=["url"],
        skipped_channels=["qr", "screenshot"],
        external_reputation_status="not_checked",
    )
    assert res.risk_score == 0
    assert res.severity == "low"
    assert res.confidence_level == "low"
    assert 0.0 <= res.confidence_score <= 1.0
    assert any("qr" in lim for lim in res.limitations)
    assert any("screenshot" in lim for lim in res.limitations)
    assert any("VirusTotal" in lim for lim in res.limitations)


def test_ml_score_alone_cannot_dominate_risk_or_confidence() -> None:
    ml_only_ev = [
        EvidenceItem(
            id="ev_ml01",
            source="message",
            category="ml_phishing_classifier",
            detail="Offline TF-IDF classifier predicted phishing.",
            weight=0.98,
            indicator_only=True,
        )
    ]
    res = compute_risk_assessment(ml_only_ev, checked_channels=["message"])
    assert res.risk_score <= MAX_ML_ONLY_RISK_SCORE
    assert res.severity in {"low", "medium"}
    assert res.confidence_level == "low"
    assert any("supporting signal only" in lim.lower() for lim in res.limitations)


def test_single_strong_signal_has_elevated_risk_but_low_confidence() -> None:
    single_ev = [
        EvidenceItem(
            id="ev_brand01",
            source="brand",
            category="brand_homograph_lookalike",
            detail="Homograph similarity indicator.",
            weight=0.85,
            indicator_only=True,
        )
    ]
    res = compute_risk_assessment(single_ev, checked_channels=["url", "brand"])
    assert res.risk_score >= 50
    assert res.confidence_level == "low"
    assert res.confidence_score <= 0.42
    assert any("single uncorroborated" in lim.lower() for lim in res.limitations)


def test_corroborated_cross_channel_signals_yield_high_risk_and_high_confidence() -> None:
    multi_ev = [
        EvidenceItem(
            id="ev_u1",
            source="url",
            category="idn_punycode",
            detail="Punycode hostname detected.",
            weight=0.68,
            indicator_only=True,
        ),
        EvidenceItem(
            id="ev_b1",
            source="brand",
            category="brand_homograph_lookalike",
            detail="Homograph resembles Apple.",
            weight=0.85,
            indicator_only=True,
        ),
        EvidenceItem(
            id="ev_m1",
            source="message",
            category="credential_request",
            detail="Requests password and OTP.",
            weight=0.72,
            indicator_only=True,
        ),
    ]
    res = compute_risk_assessment(
        multi_ev,
        checked_channels=["url", "brand", "message"],
        external_reputation_status="available",
    )
    assert res.risk_score >= 80
    assert res.severity == "critical"
    assert res.confidence_level == "high"
    assert res.confidence_score >= 0.72


def test_external_rate_limited_and_unavailable_populate_limitations() -> None:
    ev = [
        EvidenceItem(
            id="ev_u2",
            source="url",
            category="suspicious_tld",
            detail="Watchlist TLD observed.",
            weight=0.40,
            indicator_only=True,
        )
    ]
    rate_limited = compute_risk_assessment(ev, external_reputation_status="rate_limited")
    assert any("rate-limited" in lim.lower() for lim in rate_limited.limitations)

    unavailable = compute_risk_assessment(ev, external_reputation_status="unavailable")
    assert any("unavailable" in lim.lower() for lim in unavailable.limitations)


def test_risk_calculation_is_deterministic() -> None:
    ev = [
        EvidenceItem(
            id="ev_1",
            source="url",
            category="ip_hostname",
            detail="IP host used.",
            weight=0.55,
            indicator_only=True,
        ),
        EvidenceItem(
            id="ev_2",
            source="message",
            category="urgency_language",
            detail="Urgency phrasing.",
            weight=0.48,
            indicator_only=True,
        ),
    ]
    r1 = compute_risk_assessment(ev, skipped_channels=["qr"])
    r2 = compute_risk_assessment(ev, skipped_channels=["qr"])
    assert r1 == r2
