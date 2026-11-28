"""Idempotent brand catalogue seeder for `brands`, `brand_domains`, and `brand_assets`.

Populates 23 high-target global and Indian brands with their official
legitimate domains, text/keyword identifiers, and baseline asset metadata.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import get_engine
from app.db.models import Brand, BrandAsset, BrandDomain


@dataclass(frozen=True)
class BrandSeed:
    """Definition of a canonical brand seed entry."""

    name: str
    display_name: str
    category: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]


BRAND_SEEDS: tuple[BrandSeed, ...] = (
    # Indian Banking, Payments & Government / Postal
    BrandSeed(
        name="SBI",
        display_name="State Bank of India",
        category="finance",
        domains=("sbi.co.in", "onlinesbi.sbi", "yonobusiness.sbi"),
        keywords=("sbi", "state bank of india", "yono sbi", "onlinesbi"),
    ),
    BrandSeed(
        name="HDFC Bank",
        display_name="HDFC Bank",
        category="finance",
        domains=("hdfcbank.com", "netbanking.hdfcbank.com"),
        keywords=("hdfc", "hdfc bank", "hdfcbank"),
    ),
    BrandSeed(
        name="ICICI Bank",
        display_name="ICICI Bank",
        category="finance",
        domains=("icicibank.com", "icicidirect.com"),
        keywords=("icici", "icici bank", "imobile pay"),
    ),
    BrandSeed(
        name="Axis Bank",
        display_name="Axis Bank",
        category="finance",
        domains=("axisbank.com",),
        keywords=("axis bank", "axisbank"),
    ),
    BrandSeed(
        name="Kotak Mahindra Bank",
        display_name="Kotak Mahindra Bank",
        category="finance",
        domains=("kotak.com", "kotakbank.com"),
        keywords=("kotak", "kotak mahindra", "kotak 811"),
    ),
    BrandSeed(
        name="NPCI / UPI",
        display_name="NPCI / Unified Payments Interface",
        category="finance",
        domains=("npci.org.in", "bhimupi.org.in"),
        keywords=("npci", "upi", "bhim upi", "upi pin", "upi collect"),
    ),
    BrandSeed(
        name="Paytm",
        display_name="Paytm",
        category="finance",
        domains=("paytm.com", "paytmbank.com"),
        keywords=("paytm", "paytm kyc", "paytm wallet"),
    ),
    BrandSeed(
        name="PhonePe",
        display_name="PhonePe",
        category="finance",
        domains=("phonepe.com",),
        keywords=("phonepe", "phone pe"),
    ),
    BrandSeed(
        name="India Post",
        display_name="India Post",
        category="shipping",
        domains=("indiapost.gov.in", "ippbonline.com"),
        keywords=("india post", "indiapost", "speed post", "ippb"),
    ),
    BrandSeed(
        name="Income Tax India",
        display_name="Income Tax Department (India)",
        category="gov",
        domains=("incometax.gov.in", "incometaxindia.gov.in"),
        keywords=("income tax india", "e-filing", "tax refund", "pan card"),
    ),
    # Global Finance, Tech, E-Commerce, Streaming & Logistics
    BrandSeed(
        name="PayPal",
        display_name="PayPal",
        category="finance",
        domains=("paypal.com", "paypalobjects.com"),
        keywords=("paypal", "pay-pal"),
    ),
    BrandSeed(
        name="Google",
        display_name="Google",
        category="tech",
        domains=("google.com", "gmail.com", "googleapis.com", "youtube.com"),
        keywords=("google", "gmail", "google workspace", "google drive"),
    ),
    BrandSeed(
        name="Microsoft",
        display_name="Microsoft",
        category="tech",
        domains=(
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "microsoftonline.com",
            "azure.com",
        ),
        keywords=("microsoft", "office 365", "office365", "onedrive", "outlook", "sharepoint"),
    ),
    BrandSeed(
        name="Amazon",
        display_name="Amazon",
        category="ecommerce",
        domains=("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
        keywords=("amazon", "amazon prime", "amazon pay", "aws"),
    ),
    BrandSeed(
        name="Apple",
        display_name="Apple",
        category="tech",
        domains=("apple.com", "icloud.com"),
        keywords=("apple", "apple id", "appleid", "icloud"),
    ),
    BrandSeed(
        name="Netflix",
        display_name="Netflix",
        category="ecommerce",
        domains=("netflix.com",),
        keywords=("netflix", "netflix billing"),
    ),
    BrandSeed(
        name="DHL",
        display_name="DHL Express",
        category="shipping",
        domains=("dhl.com", "dhl.de"),
        keywords=("dhl", "dhl express", "dhl parcel"),
    ),
    BrandSeed(
        name="FedEx",
        display_name="FedEx",
        category="shipping",
        domains=("fedex.com",),
        keywords=("fedex", "fedex delivery"),
    ),
    BrandSeed(
        name="Meta",
        display_name="Meta / Facebook / WhatsApp",
        category="social",
        domains=("facebook.com", "meta.com", "instagram.com", "whatsapp.com"),
        keywords=("facebook", "instagram", "whatsapp", "meta security"),
    ),
    BrandSeed(
        name="LinkedIn",
        display_name="LinkedIn",
        category="social",
        domains=("linkedin.com",),
        keywords=("linkedin",),
    ),
    BrandSeed(
        name="DocuSign",
        display_name="DocuSign",
        category="tech",
        domains=("docusign.com", "docusign.net"),
        keywords=("docusign", "docusign envelope"),
    ),
    BrandSeed(
        name="Coinbase",
        display_name="Coinbase",
        category="crypto",
        domains=("coinbase.com",),
        keywords=("coinbase", "coinbase wallet"),
    ),
    BrandSeed(
        name="GitHub",
        display_name="GitHub",
        category="tech",
        domains=("github.com",),
        keywords=("github", "github security"),
    ),
)


def _seed_asset_hash(brand_name: str, primary_domain: str) -> str:
    return hashlib.sha256(f"{brand_name}:{primary_domain}:favicon".encode()).hexdigest()


def seed_brands(
    session: Session | None = None,
    seeds: Sequence[BrandSeed] = BRAND_SEEDS,
) -> dict[str, int]:
    """Idempotently populate `brands`, `brand_domains`, and `brand_assets`.

    Returns counts of newly inserted rows per table.
    """
    owns_session = session is None
    if owns_session:
        session = Session(bind=get_engine())

    inserted = {"brands": 0, "brand_domains": 0, "brand_assets": 0}
    try:
        for seed in seeds:
            brand = session.scalar(select(Brand).where(Brand.name == seed.name))
            if brand is None:
                brand = Brand(
                    name=seed.name,
                    display_name=seed.display_name,
                    category=seed.category,
                    keywords_json=list(seed.keywords),
                    is_active=True,
                )
                session.add(brand)
                session.flush()
                inserted["brands"] += 1
            else:
                brand.display_name = seed.display_name
                brand.category = seed.category
                brand.keywords_json = list(seed.keywords)

            existing_domains = set(
                session.scalars(
                    select(BrandDomain.domain).where(BrandDomain.brand_id == brand.id)
                ).all()
            )
            for idx, domain in enumerate(seed.domains):
                normalized_domain = domain.strip().lower()
                if normalized_domain not in existing_domains:
                    session.add(
                        BrandDomain(
                            brand_id=brand.id,
                            domain=normalized_domain,
                            is_primary=(idx == 0),
                        )
                    )
                    existing_domains.add(normalized_domain)
                    inserted["brand_domains"] += 1

            primary_domain = seed.domains[0].strip().lower()
            asset_url = f"https://{primary_domain}/favicon.ico"
            existing_asset = session.scalar(
                select(BrandAsset).where(
                    BrandAsset.brand_id == brand.id,
                    BrandAsset.asset_type == "favicon",
                    BrandAsset.storage_url == asset_url,
                )
            )
            if existing_asset is None:
                session.add(
                    BrandAsset(
                        brand_id=brand.id,
                        asset_type="favicon",
                        storage_url=asset_url,
                        content_hash=_seed_asset_hash(seed.name, primary_domain),
                    )
                )
                inserted["brand_assets"] += 1

        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        if owns_session:
            session.close()

    return inserted


if __name__ == "__main__":
    counts = seed_brands()
    print(f"Brand seed complete: {counts}")
