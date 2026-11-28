"""Unit tests for app/services/brand_analyzer.py."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.seed_brands import seed_brands
from app.services.brand_analyzer import analyze_brand, levenshtein_distance


def test_levenshtein_distance_basics() -> None:
    assert levenshtein_distance("paypal", "paypal") == 0
    assert levenshtein_distance("paypal", "paypa1") == 1
    assert levenshtein_distance("microsoft", "microsft") == 1


def test_official_brand_domains_produce_no_evidence() -> None:
    assert analyze_brand("https://www.sbi.co.in/web/personal-banking") == []
    assert analyze_brand("onlinesbi.sbi") == []
    assert (
        analyze_brand(
            "https://www.paypal.com/signin",
            extracted_text="Sign in to PayPal",
        )
        == []
    )
    assert analyze_brand("netbanking.hdfcbank.com") == []


def test_subdomain_and_label_spoofing_detection() -> None:
    sbi_ev = analyze_brand("sbi-login.evil.com")
    assert len(sbi_ev) >= 1
    assert sbi_ev[0].source == "brand"
    assert sbi_ev[0].category == "brand_subdomain_spoofing"
    assert sbi_ev[0].indicator_only is True
    assert "not definitive proof" in sbi_ev[0].detail.lower()

    pp_ev = analyze_brand("https://paypal.verify-session.xyz/login")
    assert any(ev.category == "brand_subdomain_spoofing" for ev in pp_ev)
    assert all(ev.indicator_only is True for ev in pp_ev)


def test_typosquatting_edit_distance_detection() -> None:
    ev_list = analyze_brand("https://payapl.com/login")
    assert any(ev.category == "brand_typosquatting" for ev in ev_list)
    typo = next(ev for ev in ev_list if ev.category == "brand_typosquatting")
    assert typo.source == "brand"
    assert typo.indicator_only is True
    assert "not definitive proof" in typo.detail.lower()

    ms_ev = analyze_brand("microsft.com")
    assert any(ev.category == "brand_typosquatting" for ev in ms_ev)

    hdfc_ev = analyze_brand("hdfcbnk.com")
    assert len(hdfc_ev) >= 1 and all(ev.indicator_only is True for ev in hdfc_ev)


def test_idn_homograph_lookalike_detection() -> None:
    ev_list = analyze_brand("https://xn--80ak6aa92e.com/login")
    assert len(ev_list) >= 1
    homograph = ev_list[0]
    assert homograph.source == "brand"
    assert homograph.category == "brand_homograph_lookalike"
    assert homograph.indicator_only is True
    assert "indicator only" in homograph.detail.lower()


def test_extracted_text_mismatch_and_db_session_integration() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        seed_brands(session=session)
        ev_list = analyze_brand(
            "https://kyc-update-portal.xyz/verify",
            extracted_text="State Bank of India YONO SBI KYC update required immediately.",
            session=session,
        )
        assert any(ev.category == "brand_text_domain_mismatch" for ev in ev_list)
        assert all(ev.indicator_only is True for ev in ev_list)
        assert all(ev.source == "brand" for ev in ev_list)
