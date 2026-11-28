"""SQLAlchemy ORM models for the PhishGuard Unified Threat Intelligence platform.

Tables
------
- ``users``             – extension / API consumer accounts
- ``scans``             – top-level scan / investigation sessions
- ``scan_inputs``       – sanitised per-channel input metadata (NO raw text)
- ``scan_evidence``     – individual evidence items linked to a scan
- ``phishing_reports``  – finalised PhishingDNA reports
- ``brands``            – canonical brand identity catalogue
- ``brand_domains``     – official domains belonging to a brand
- ``brand_assets``      – logos / visual reference assets for a brand
- ``threat_indicators`` – IOC-style threat indicator records
- ``model_metadata``    – ML model artifact versioning and metrics
- ``incidents``         – legacy incident table (kept for backward compat)

Data-minimisation policy
~~~~~~~~~~~~~~~~~~~~~~~~
``scan_inputs`` stores only:
  • SHA-256 hash of the raw text  (``content_sha256``)
  • character count               (``char_count``)
  • boolean feature flags          (``has_urgency``, ``has_credential_request``, …)
  • sanitised extracted URL list   (``extracted_urls_json``)

Raw message bodies, visible-text captures, and other PII are **never** written
to any column in this schema.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid_hex() -> str:
    return uuid.uuid4().hex


# ---------------------------------------------------------------------------
# users
# ---------------------------------------------------------------------------

class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    email: Mapped[str | None] = mapped_column(String(320), unique=True, nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_provider: Mapped[str] = mapped_column(
        String(32), default="local", comment="local | google | extension",
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow,
    )

    scans: Mapped[list[Scan]] = relationship(back_populates="user", lazy="selectin")


# ---------------------------------------------------------------------------
# scans – top-level investigation session
# ---------------------------------------------------------------------------

class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    user_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
    )
    status: Mapped[str] = mapped_column(
        String(32), default="pending",
        comment="pending | running | completed | failed",
    )
    source_channel: Mapped[str] = mapped_column(
        String(32), default="api",
        comment="api | extension | scheduled",
    )
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    severity: Mapped[str | None] = mapped_column(
        String(16), nullable=True,
        comment="low | medium | high | critical",
    )
    threat_classification: Mapped[str | None] = mapped_column(String(128), nullable=True)
    primary_objective: Mapped[str | None] = mapped_column(String(128), nullable=True)
    suspected_brand_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("brands.id", ondelete="SET NULL"), nullable=True,
    )
    attack_graph_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    explanation_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    recommended_actions_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    limitations_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    external_reputation_status: Mapped[str] = mapped_column(
        String(32), default="not_checked",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    user: Mapped[User | None] = relationship(back_populates="scans")
    inputs: Mapped[list[ScanInput]] = relationship(
        back_populates="scan", lazy="selectin", cascade="all, delete-orphan",
    )
    evidence_items: Mapped[list[ScanEvidence]] = relationship(
        back_populates="scan", lazy="selectin", cascade="all, delete-orphan",
    )
    report: Mapped[PhishingReport | None] = relationship(
        back_populates="scan", uselist=False, lazy="selectin", cascade="all, delete-orphan",
    )
    suspected_brand: Mapped[Brand | None] = relationship(lazy="joined")

    __table_args__ = (
        Index("ix_scans_user_id", "user_id"),
        Index("ix_scans_status", "status"),
        Index("ix_scans_created_at", "created_at"),
    )


# ---------------------------------------------------------------------------
# scan_inputs – sanitised per-channel input metadata (DATA MINIMISATION)
# ---------------------------------------------------------------------------

class ScanInput(Base):
    """Stores sanitised metadata/hashes for each input channel.

    **Raw message text, visible_text, and other PII are NEVER stored.**
    Only structural hashes, character counts, and boolean feature flags
    are persisted for auditability and reproducibility.
    """
    __tablename__ = "scan_inputs"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False,
    )
    input_channel: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="url | message | visible_text | qr | screenshot",
    )
    # URL inputs may be stored as-is (not PII under our policy).
    submitted_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    normalized_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registered_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Sanitised message/visible_text metadata – NO raw text columns.
    content_sha256: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="SHA-256 hex digest of the raw input text (for dedup/audit only).",
    )
    char_count: Mapped[int | None] = mapped_column(
        Integer, nullable=True,
        comment="Character length of the raw input text.",
    )
    has_urgency: Mapped[bool] = mapped_column(Boolean, default=False)
    has_credential_request: Mapped[bool] = mapped_column(Boolean, default=False)
    has_financial_request: Mapped[bool] = mapped_column(Boolean, default=False)
    suspicious_phrase_count: Mapped[int] = mapped_column(Integer, default=0)
    embedded_url_count: Mapped[int] = mapped_column(Integer, default=0)
    extracted_urls_json: Mapped[list | None] = mapped_column(
        JSON, nullable=True,
        comment="Sanitised list of URLs extracted from text inputs.",
    )
    model_prediction: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="phishing | legitimate | null",
    )
    model_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)

    url_features_json: Mapped[dict | None] = mapped_column(
        JSON, nullable=True,
        comment="Full UrlFeatures dict from static URL analyzer.",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )

    scan: Mapped[Scan] = relationship(back_populates="inputs")

    __table_args__ = (
        Index("ix_scan_inputs_scan_id", "scan_id"),
        Index("ix_scan_inputs_hostname", "hostname"),
        Index("ix_scan_inputs_content_sha256", "content_sha256"),
    )


# ---------------------------------------------------------------------------
# scan_evidence – evidence items linked to a scan
# ---------------------------------------------------------------------------

class ScanEvidence(Base):
    __tablename__ = "scan_evidence"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="Logical evidence ID (ev_xxxx) from the analysis pipeline.",
    )
    source: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="url | message | brand | qr | screenshot | virustotal",
    )
    category: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str] = mapped_column(
        Text, nullable=False,
        comment="Explainable, non-sensitive description. Never raw PII.",
    )
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity: Mapped[str | None] = mapped_column(
        String(16), nullable=True, comment="info | low | medium | high | critical",
    )
    indicator_only: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )

    scan: Mapped[Scan] = relationship(back_populates="evidence_items")

    __table_args__ = (
        Index("ix_scan_evidence_scan_id", "scan_id"),
        Index("ix_scan_evidence_category", "category"),
        UniqueConstraint("scan_id", "evidence_id", name="uq_scan_evidence_id"),
    )


# ---------------------------------------------------------------------------
# phishing_reports – finalised PhishingDNA reports
# ---------------------------------------------------------------------------

class PhishingReport(Base):
    __tablename__ = "phishing_reports"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True,
    )
    incident_id: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True,
        comment="External-facing incident identifier (inc_xxxx).",
    )
    report_json: Mapped[dict] = mapped_column(
        JSON, nullable=False,
        comment="Full serialised PhishingDNAReport (sanitised, no raw PII).",
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(16), nullable=False)
    threat_classification: Mapped[str] = mapped_column(String(128), nullable=False)
    suspected_brand_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("brands.id", ondelete="SET NULL"), nullable=True,
    )
    external_reputation_status: Mapped[str] = mapped_column(
        String(32), default="not_checked",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )

    scan: Mapped[Scan] = relationship(back_populates="report")
    suspected_brand: Mapped[Brand | None] = relationship(lazy="joined")

    __table_args__ = (
        Index("ix_phishing_reports_incident_id", "incident_id"),
        Index("ix_phishing_reports_risk_score", "risk_score"),
        Index("ix_phishing_reports_severity", "severity"),
    )


# ---------------------------------------------------------------------------
# brands – canonical brand identity catalogue
# ---------------------------------------------------------------------------

class Brand(Base):
    __tablename__ = "brands"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    category: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="finance | tech | ecommerce | social | shipping | crypto | gov | other",
    )
    keywords_json: Mapped[list | None] = mapped_column(
        JSON, nullable=True,
        comment="Basic text/keyword identifiers used for brand detection.",
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow,
    )

    domains: Mapped[list[BrandDomain]] = relationship(
        back_populates="brand", lazy="selectin", cascade="all, delete-orphan",
    )
    assets: Mapped[list[BrandAsset]] = relationship(
        back_populates="brand", lazy="selectin", cascade="all, delete-orphan",
    )


# ---------------------------------------------------------------------------
# brand_domains – official domains belonging to a brand
# ---------------------------------------------------------------------------

class BrandDomain(Base):
    __tablename__ = "brand_domains"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    brand_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("brands.id", ondelete="CASCADE"), nullable=False,
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )

    brand: Mapped[Brand] = relationship(back_populates="domains")

    __table_args__ = (
        UniqueConstraint("brand_id", "domain", name="uq_brand_domain"),
        Index("ix_brand_domains_domain", "domain"),
    )


# ---------------------------------------------------------------------------
# brand_assets – logos / visual reference assets
# ---------------------------------------------------------------------------

class BrandAsset(Base):
    __tablename__ = "brand_assets"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    brand_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("brands.id", ondelete="CASCADE"), nullable=False,
    )
    asset_type: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="logo | favicon | login_screenshot | email_template",
    )
    storage_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    storage_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    content_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="SHA-256 of the asset binary for dedup.",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )

    brand: Mapped[Brand] = relationship(back_populates="assets")

    __table_args__ = (
        Index("ix_brand_assets_brand_id", "brand_id"),
    )


# ---------------------------------------------------------------------------
# threat_indicators – IOC-style records
# ---------------------------------------------------------------------------

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    indicator_type: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="domain | url | ip | email | hash | phone",
    )
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    value_hash: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="SHA-256 of value for indexed lookups.",
    )
    source: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="internal | virustotal | phishtank | user_report",
    )
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    __table_args__ = (
        Index("ix_threat_indicators_value_hash", "value_hash"),
        Index("ix_threat_indicators_type", "indicator_type"),
        Index("ix_threat_indicators_source", "source"),
        UniqueConstraint("indicator_type", "value_hash", name="uq_indicator_type_hash"),
    )


# ---------------------------------------------------------------------------
# model_metadata – ML model artifact versioning & metrics
# ---------------------------------------------------------------------------

class ModelMetadata(Base):
    __tablename__ = "model_metadata"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True, default=_uuid_hex,
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    artifact_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="SHA-256 of the serialised model artifact.",
    )
    framework: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="sklearn | pytorch | tensorflow | onnx",
    )
    accuracy: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    training_samples: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    promoted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow,
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("model_name", "model_version", name="uq_model_name_version"),
        Index("ix_model_metadata_active", "is_active"),
    )
