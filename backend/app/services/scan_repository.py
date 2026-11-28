"""SQLAlchemy repository for scans, sanitised scan_inputs, evidence, reports, and dashboard.

Uses MySQL 8.4 when configured and reachable; falls back cleanly to an
in-memory SQLite SQLAlchemy engine (`StaticPool`) when MySQL is unavailable
so ORM queries, history, deletion, and dashboard aggregation always work.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import create_engine, desc, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.base import Base, get_engine
from app.db.models import Brand, PhishingReport, Scan, ScanEvidence, ScanInput, User
from app.schemas.threat import PhishingDNAReport

logger = logging.getLogger(__name__)


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ScanRepository:
    """ORM persistence layer for Unified Threat Intelligence scans and reports."""

    def __init__(self, engine: Engine | None = None) -> None:
        self._explicit_engine = engine
        self._fallback_engine: Engine | None = None
        self._lock = threading.Lock()
        self._initialized = False

    def _get_active_engine(self) -> Engine:
        if self._explicit_engine is not None:
            if not self._initialized:
                Base.metadata.create_all(self._explicit_engine)
                self._initialized = True
            return self._explicit_engine

        if self._fallback_engine is not None:
            return self._fallback_engine

        try:
            mysql_engine = get_engine()
            with mysql_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            Base.metadata.create_all(mysql_engine)
            self._initialized = True
            return mysql_engine
        except SQLAlchemyError as exc:
            logger.warning(
                "MySQL unavailable for ScanRepository (%s); using in-memory SQLite fallback.",
                type(exc).__name__,
            )
            with self._lock:
                if self._fallback_engine is None:
                    self._fallback_engine = create_engine(
                        "sqlite:///:memory:",
                        connect_args={"check_same_thread": False},
                        poolclass=StaticPool,
                    )
                    Base.metadata.create_all(self._fallback_engine)
            return self._fallback_engine

    def _session(self) -> Session:
        return Session(bind=self._get_active_engine())

    def reset_fallback(self) -> None:
        """Reset in-memory fallback DB (used in tests)."""
        with self._lock:
            if self._fallback_engine is not None:
                Base.metadata.drop_all(self._fallback_engine)
                Base.metadata.create_all(self._fallback_engine)

    def save_investigation(
        self,
        *,
        report: PhishingDNAReport,
        user_id: str | None = None,
        source_channel: str = "api",
        raw_inputs: dict[str, str | None] | None = None,
        url_features: dict[str, Any] | None = None,
        message_features: dict[str, Any] | None = None,
        model_prediction: str | None = None,
        model_confidence: float | None = None,
        model_version: str | None = None,
    ) -> str:
        """Persist Scan, sanitised ScanInputs (NO raw text), ScanEvidence, and PhishingReport."""
        scan_id = f"scan_{uuid.uuid4().hex[:16]}"
        now = datetime.now(UTC)
        raw_inputs = raw_inputs or {}

        with self._session() as session:
            if user_id:
                existing_user = session.get(User, user_id)
                if existing_user is None:
                    session.add(User(id=user_id, auth_provider="extension"))

            suspected_brand_id: str | None = None
            if report.suspected_brand:
                brand_row = session.scalar(
                    select(Brand).where(Brand.name == report.suspected_brand)
                )
                if brand_row is not None:
                    suspected_brand_id = brand_row.id

            scan = Scan(
                id=scan_id,
                user_id=user_id,
                status="completed",
                source_channel=source_channel,
                risk_score=report.risk_score,
                confidence_score=report.confidence_score,
                confidence_level=report.confidence_level,
                severity=report.severity,
                threat_classification=report.threat_classification,
                primary_objective=report.attacker_intent.primary_objective,
                suspected_brand_id=suspected_brand_id,
                attack_graph_json=report.attack_graph.model_dump(mode="json"),
                explanation_json=report.explanation.model_dump(mode="json"),
                recommended_actions_json=list(report.recommended_actions),
                limitations_json=list(report.limitations),
                external_reputation_status=report.external_reputation_status,
                created_at=now,
                completed_at=now,
            )
            session.add(scan)
            session.flush()

            # Sanitised ScanInputs (data minimisation: hashes & flags only, NO raw text)
            for channel in ("url", "message", "visible_text", "qr_payload", "ocr_text"):
                val = raw_inputs.get(channel)
                if not val:
                    continue
                if channel == "url":
                    session.add(
                        ScanInput(
                            scan_id=scan_id,
                            input_channel="url",
                            submitted_url=val[:2048],
                            normalized_url=(url_features or {}).get("normalized_url") or val[:2048],
                            hostname=(url_features or {}).get("ascii_hostname"),
                            registered_domain=(url_features or {}).get("registered_domain"),
                            url_features_json=url_features,
                        )
                    )
                else:
                    feats = message_features if channel == "message" else {}
                    session.add(
                        ScanInput(
                            scan_id=scan_id,
                            input_channel="qr" if channel == "qr_payload" else ("screenshot" if channel == "ocr_text" else channel),
                            content_sha256=_sha256_text(val),
                            char_count=len(val),
                            has_urgency=bool((feats or {}).get("urgency_detected", False)),
                            has_credential_request=bool((feats or {}).get("credential_request_detected", False)),
                            has_financial_request=bool((feats or {}).get("financial_request_detected", False)),
                            suspicious_phrase_count=len((feats or {}).get("suspicious_phrases") or []),
                            embedded_url_count=len((feats or {}).get("embedded_urls") or []),
                            extracted_urls_json=list((feats or {}).get("embedded_urls") or []) or None,
                            model_prediction=model_prediction if channel == "message" else None,
                            model_confidence=model_confidence if channel == "message" else None,
                            model_version=model_version if channel == "message" else None,
                        )
                    )

            for ev in report.evidence:
                session.add(
                    ScanEvidence(
                        scan_id=scan_id,
                        evidence_id=ev.id,
                        source=ev.source,
                        category=ev.category,
                        detail=ev.detail,
                        weight=ev.weight,
                        indicator_only=ev.indicator_only,
                    )
                )

            session.add(
                PhishingReport(
                    scan_id=scan_id,
                    incident_id=report.incident_id,
                    report_json=report.model_dump(mode="json"),
                    risk_score=report.risk_score,
                    severity=report.severity,
                    confidence_score=report.confidence_score,
                    confidence_level=report.confidence_level,
                    threat_classification=report.threat_classification,
                    suspected_brand_id=suspected_brand_id,
                    external_reputation_status=report.external_reputation_status,
                )
            )
            session.commit()
        return scan_id

    def get_report_by_incident_id(self, incident_id: str) -> PhishingDNAReport | None:
        with self._session() as session:
            row = session.scalar(
                select(PhishingReport).where(PhishingReport.incident_id == incident_id)
            )
            if row is None:
                return None
            return PhishingDNAReport.model_validate(row.report_json)

    def list_history(
        self,
        *,
        user_id: str | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        with self._session() as session:
            stmt = select(Scan).order_by(desc(Scan.created_at)).limit(limit)
            if user_id is not None:
                stmt = stmt.where(Scan.user_id == user_id)
            scans = session.scalars(stmt).all()
            items: list[dict[str, Any]] = []
            for scan in scans:
                items.append(
                    {
                        "scan_id": scan.id,
                        "incident_id": scan.report.incident_id if scan.report else None,
                        "user_id": scan.user_id,
                        "is_guest": scan.user_id is None,
                        "risk_score": scan.risk_score,
                        "severity": scan.severity,
                        "confidence_level": scan.confidence_level,
                        "threat_classification": scan.threat_classification,
                        "created_at": scan.created_at.isoformat() if scan.created_at else None,
                    }
                )
            return items

    def delete_scan(self, scan_id: str, *, user_id: str | None = None) -> Literal["deleted", "not_found", "forbidden"]:
        with self._session() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return "not_found"
            if scan.user_id is not None and scan.user_id != user_id:
                return "forbidden"
            session.delete(scan)
            session.commit()
            return "deleted"

    def get_dashboard_summary(self, *, recent_limit: int = 10) -> dict[str, Any]:
        with self._session() as session:
            total_scans = int(session.scalar(select(func.count()).select_from(Scan)) or 0)
            threats_detected = int(
                session.scalar(
                    select(func.count())
                    .select_from(Scan)
                    .where((Scan.risk_score >= 50) | (Scan.severity.in_(["high", "critical"])))
                )
                or 0
            )
            dist_rows = session.execute(
                select(Scan.severity, func.count()).group_by(Scan.severity)
            ).all()
            risk_distribution = {"low": 0, "medium": 0, "high": 0, "critical": 0}
            for sev, cnt in dist_rows:
                if sev in risk_distribution:
                    risk_distribution[sev] = int(cnt)

            recent_scans = session.scalars(
                select(Scan).order_by(desc(Scan.created_at)).limit(recent_limit)
            ).all()
            recent_activity = [
                {
                    "scan_id": s.id,
                    "incident_id": s.report.incident_id if s.report else None,
                    "risk_score": s.risk_score,
                    "severity": s.severity,
                    "threat_classification": s.threat_classification,
                    "created_at": s.created_at.isoformat() if s.created_at else None,
                }
                for s in recent_scans
            ]
            return {
                "total_scans": total_scans,
                "threats_detected": threats_detected,
                "risk_distribution": risk_distribution,
                "recent_activity": recent_activity,
            }


_DEFAULT_REPO = ScanRepository()


def get_scan_repository() -> ScanRepository:
    """Return the shared ScanRepository instance."""
    return _DEFAULT_REPO
