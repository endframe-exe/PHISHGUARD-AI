"""initial_prd_tables

Revision ID: e01eeb924d8e
Revises:
Create Date: 2026-11-28 19:40:44.650072

Creates the full PRD table set for the PhishGuard Unified Threat Intelligence
platform on MySQL 8.4:

  users, scans, scan_inputs, scan_evidence, phishing_reports,
  brands, brand_domains, brand_assets, threat_indicators, model_metadata

Data-minimisation: scan_inputs stores ONLY sanitised metadata/hashes,
never raw message text or visible_text.
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'e01eeb924d8e'
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create all PRD tables."""

    # ── users ─────────────────────────────────────────────────────────
    op.create_table(
        'users',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('email', sa.String(320), unique=True, nullable=True),
        sa.Column('display_name', sa.String(255), nullable=True),
        sa.Column('auth_provider', sa.String(32), nullable=False, server_default='local',
                  comment='local | google | extension'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('1')),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )

    # ── brands ────────────────────────────────────────────────────────
    op.create_table(
        'brands',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('name', sa.String(255), nullable=False, unique=True),
        sa.Column('display_name', sa.String(255), nullable=True),
        sa.Column('category', sa.String(64), nullable=True,
                  comment='finance | tech | ecommerce | social | shipping | crypto | gov | other'),
        sa.Column('keywords_json', sa.JSON(), nullable=True,
                  comment='Basic text/keyword identifiers used for brand detection.'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('1')),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )

    # ── brand_domains ─────────────────────────────────────────────────
    op.create_table(
        'brand_domains',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('brand_id', sa.String(64),
                  sa.ForeignKey('brands.id', ondelete='CASCADE'), nullable=False),
        sa.Column('domain', sa.String(255), nullable=False),
        sa.Column('is_primary', sa.Boolean(), nullable=False, server_default=sa.text('0')),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint('brand_id', 'domain', name='uq_brand_domain'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_brand_domains_domain', 'brand_domains', ['domain'])

    # ── brand_assets ──────────────────────────────────────────────────
    op.create_table(
        'brand_assets',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('brand_id', sa.String(64),
                  sa.ForeignKey('brands.id', ondelete='CASCADE'), nullable=False),
        sa.Column('asset_type', sa.String(32), nullable=False,
                  comment='logo | favicon | login_screenshot | email_template'),
        sa.Column('storage_path', sa.String(1024), nullable=True),
        sa.Column('storage_url', sa.String(2048), nullable=True),
        sa.Column('content_hash', sa.String(64), nullable=True,
                  comment='SHA-256 of the asset binary for dedup.'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_brand_assets_brand_id', 'brand_assets', ['brand_id'])

    # ── scans ─────────────────────────────────────────────────────────
    op.create_table(
        'scans',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('user_id', sa.String(64),
                  sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('status', sa.String(32), nullable=False, server_default='pending',
                  comment='pending | running | completed | failed'),
        sa.Column('source_channel', sa.String(32), nullable=False, server_default='api',
                  comment='api | extension | scheduled'),
        sa.Column('risk_score', sa.Integer(), nullable=True),
        sa.Column('confidence_score', sa.Float(), nullable=True),
        sa.Column('confidence_level', sa.String(16), nullable=True),
        sa.Column('severity', sa.String(16), nullable=True,
                  comment='low | medium | high | critical'),
        sa.Column('threat_classification', sa.String(128), nullable=True),
        sa.Column('primary_objective', sa.String(128), nullable=True),
        sa.Column('suspected_brand_id', sa.String(64),
                  sa.ForeignKey('brands.id', ondelete='SET NULL'), nullable=True),
        sa.Column('attack_graph_json', sa.JSON(), nullable=True),
        sa.Column('explanation_json', sa.JSON(), nullable=True),
        sa.Column('recommended_actions_json', sa.JSON(), nullable=True),
        sa.Column('limitations_json', sa.JSON(), nullable=True),
        sa.Column('external_reputation_status', sa.String(32), nullable=False,
                  server_default='not_checked'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_scans_user_id', 'scans', ['user_id'])
    op.create_index('ix_scans_status', 'scans', ['status'])
    op.create_index('ix_scans_created_at', 'scans', ['created_at'])

    # ── scan_inputs (DATA MINIMISATION – NO raw text columns) ─────────
    op.create_table(
        'scan_inputs',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('scan_id', sa.String(64),
                  sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('input_channel', sa.String(32), nullable=False,
                  comment='url | message | visible_text | qr | screenshot'),
        sa.Column('submitted_url', sa.String(2048), nullable=True),
        sa.Column('normalized_url', sa.String(2048), nullable=True),
        sa.Column('hostname', sa.String(255), nullable=True),
        sa.Column('registered_domain', sa.String(255), nullable=True),
        # Sanitised metadata only – NO raw text columns
        sa.Column('content_sha256', sa.String(64), nullable=True,
                  comment='SHA-256 hex digest of raw input text (dedup/audit only).'),
        sa.Column('char_count', sa.Integer(), nullable=True,
                  comment='Character length of the raw input text.'),
        sa.Column('has_urgency', sa.Boolean(), nullable=False, server_default=sa.text('0')),
        sa.Column('has_credential_request', sa.Boolean(), nullable=False, server_default=sa.text('0')),
        sa.Column('has_financial_request', sa.Boolean(), nullable=False, server_default=sa.text('0')),
        sa.Column('suspicious_phrase_count', sa.Integer(), nullable=False, server_default=sa.text('0')),
        sa.Column('embedded_url_count', sa.Integer(), nullable=False, server_default=sa.text('0')),
        sa.Column('extracted_urls_json', sa.JSON(), nullable=True,
                  comment='Sanitised list of URLs extracted from text inputs.'),
        sa.Column('model_prediction', sa.String(32), nullable=True,
                  comment='phishing | legitimate | null'),
        sa.Column('model_confidence', sa.Float(), nullable=True),
        sa.Column('model_version', sa.String(64), nullable=True),
        sa.Column('url_features_json', sa.JSON(), nullable=True,
                  comment='Full UrlFeatures dict from static URL analyzer.'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_scan_inputs_scan_id', 'scan_inputs', ['scan_id'])
    op.create_index('ix_scan_inputs_hostname', 'scan_inputs', ['hostname'])
    op.create_index('ix_scan_inputs_content_sha256', 'scan_inputs', ['content_sha256'])

    # ── scan_evidence ─────────────────────────────────────────────────
    op.create_table(
        'scan_evidence',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('scan_id', sa.String(64),
                  sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('evidence_id', sa.String(64), nullable=False,
                  comment='Logical evidence ID (ev_xxxx) from the analysis pipeline.'),
        sa.Column('source', sa.String(32), nullable=False,
                  comment='url | message | brand | qr | screenshot | virustotal'),
        sa.Column('category', sa.String(128), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False,
                  comment='Explainable, non-sensitive description. Never raw PII.'),
        sa.Column('weight', sa.Float(), nullable=False, server_default=sa.text('0')),
        sa.Column('severity', sa.String(16), nullable=True,
                  comment='info | low | medium | high | critical'),
        sa.Column('indicator_only', sa.Boolean(), nullable=False, server_default=sa.text('1')),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint('scan_id', 'evidence_id', name='uq_scan_evidence_id'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_scan_evidence_scan_id', 'scan_evidence', ['scan_id'])
    op.create_index('ix_scan_evidence_category', 'scan_evidence', ['category'])

    # ── phishing_reports ──────────────────────────────────────────────
    op.create_table(
        'phishing_reports',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('scan_id', sa.String(64),
                  sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False, unique=True),
        sa.Column('incident_id', sa.String(64), nullable=False, unique=True,
                  comment='External-facing incident identifier (inc_xxxx).'),
        sa.Column('report_json', sa.JSON(), nullable=False,
                  comment='Full serialised PhishingDNAReport (sanitised, no raw PII).'),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('severity', sa.String(16), nullable=False),
        sa.Column('confidence_score', sa.Float(), nullable=False),
        sa.Column('confidence_level', sa.String(16), nullable=False),
        sa.Column('threat_classification', sa.String(128), nullable=False),
        sa.Column('suspected_brand_id', sa.String(64),
                  sa.ForeignKey('brands.id', ondelete='SET NULL'), nullable=True),
        sa.Column('external_reputation_status', sa.String(32), nullable=False,
                  server_default='not_checked'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_phishing_reports_incident_id', 'phishing_reports', ['incident_id'])
    op.create_index('ix_phishing_reports_risk_score', 'phishing_reports', ['risk_score'])
    op.create_index('ix_phishing_reports_severity', 'phishing_reports', ['severity'])

    # ── threat_indicators ─────────────────────────────────────────────
    op.create_table(
        'threat_indicators',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('indicator_type', sa.String(32), nullable=False,
                  comment='domain | url | ip | email | hash | phone'),
        sa.Column('value', sa.String(2048), nullable=False),
        sa.Column('value_hash', sa.String(64), nullable=False,
                  comment='SHA-256 of value for indexed lookups.'),
        sa.Column('source', sa.String(64), nullable=False,
                  comment='internal | virustotal | phishtank | user_report'),
        sa.Column('confidence', sa.Float(), nullable=False, server_default=sa.text('0')),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('1')),
        sa.Column('metadata_json', sa.JSON(), nullable=True),
        sa.UniqueConstraint('indicator_type', 'value_hash', name='uq_indicator_type_hash'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_threat_indicators_value_hash', 'threat_indicators', ['value_hash'])
    op.create_index('ix_threat_indicators_type', 'threat_indicators', ['indicator_type'])
    op.create_index('ix_threat_indicators_source', 'threat_indicators', ['source'])

    # ── model_metadata ────────────────────────────────────────────────
    op.create_table(
        'model_metadata',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('model_name', sa.String(128), nullable=False),
        sa.Column('model_version', sa.String(64), nullable=False),
        sa.Column('artifact_path', sa.String(1024), nullable=True),
        sa.Column('artifact_hash', sa.String(64), nullable=True,
                  comment='SHA-256 of the serialised model artifact.'),
        sa.Column('framework', sa.String(64), nullable=True,
                  comment='sklearn | pytorch | tensorflow | onnx'),
        sa.Column('accuracy', sa.Float(), nullable=True),
        sa.Column('precision_score', sa.Float(), nullable=True),
        sa.Column('recall_score', sa.Float(), nullable=True),
        sa.Column('f1_score', sa.Float(), nullable=True),
        sa.Column('training_samples', sa.Integer(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('1')),
        sa.Column('promoted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.UniqueConstraint('model_name', 'model_version', name='uq_model_name_version'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )
    op.create_index('ix_model_metadata_active', 'model_metadata', ['is_active'])


def downgrade() -> None:
    """Drop all PRD tables in reverse dependency order."""
    op.drop_table('model_metadata')
    op.drop_table('threat_indicators')
    op.drop_table('phishing_reports')
    op.drop_table('scan_evidence')
    op.drop_table('scan_inputs')
    op.drop_table('scans')
    op.drop_table('brand_assets')
    op.drop_table('brand_domains')
    op.drop_table('brands')
    op.drop_table('users')
