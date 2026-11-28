"""Tests for SQLAlchemy PRD models, data minimisation, and idempotent brand seeding."""

from __future__ import annotations

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import Brand, BrandAsset, BrandDomain, ScanInput
from app.db.seed_brands import BRAND_SEEDS, seed_brands

EXPECTED_PRD_TABLES = {
    "users",
    "scans",
    "scan_inputs",
    "scan_evidence",
    "phishing_reports",
    "brands",
    "brand_domains",
    "brand_assets",
    "threat_indicators",
    "model_metadata",
}


def test_prd_tables_registered_in_metadata() -> None:
    assert EXPECTED_PRD_TABLES.issubset(set(Base.metadata.tables.keys()))


def test_scan_inputs_enforces_data_minimisation() -> None:
    col_names = set(ScanInput.__table__.columns.keys())
    forbidden_raw_cols = {"raw_message", "raw_text", "message", "visible_text", "body", "raw_body"}
    assert col_names.isdisjoint(forbidden_raw_cols)
    assert {"content_sha256", "char_count", "has_urgency", "has_credential_request"}.issubset(
        col_names
    )


def test_seed_brands_idempotent_without_duplicates() -> None:
    assert 20 <= len(BRAND_SEEDS) <= 25

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        first_counts = seed_brands(session=session)
        assert first_counts["brands"] == len(BRAND_SEEDS)
        assert first_counts["brand_domains"] >= len(BRAND_SEEDS)
        assert first_counts["brand_assets"] == len(BRAND_SEEDS)

        # Second run must insert zero duplicate rows
        second_counts = seed_brands(session=session)
        assert second_counts == {"brands": 0, "brand_domains": 0, "brand_assets": 0}

        total_brands = session.scalar(select(func.count()).select_from(Brand))
        total_domains = session.scalar(select(func.count()).select_from(BrandDomain))
        total_assets = session.scalar(select(func.count()).select_from(BrandAsset))
        assert total_brands == len(BRAND_SEEDS)
        assert total_domains == first_counts["brand_domains"]
        assert total_assets == len(BRAND_SEEDS)

        sbi = session.scalar(select(Brand).where(Brand.name == "SBI"))
        assert sbi is not None
        assert "sbi.co.in" in {d.domain for d in sbi.domains}
        assert sbi.keywords_json and "sbi" in sbi.keywords_json
