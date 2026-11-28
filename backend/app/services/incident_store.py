"""Sanitized MySQL incident persistence store with in-memory fallback.

Stores structured ThreatAssessment, AttackGraph, Explanation, and sanitized
URL/message summaries in MySQL without ever persisting raw sensitive message or
page text.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pymysql
from dotenv import load_dotenv
from pymysql.cursors import DictCursor

from app.schemas.threat import IncidentReport

logger = logging.getLogger(__name__)

_SAFE_DB_NAME_RE = re.compile(r"^[a-zA-Z0-9_]{1,64}$")

CREATE_INCIDENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id VARCHAR(64) PRIMARY KEY,
    created_at VARCHAR(64) NOT NULL,
    submitted_url VARCHAR(2048) NULL,
    input_channels JSON NOT NULL,
    risk_score INT NOT NULL,
    confidence_level VARCHAR(16) NOT NULL,
    confidence_score DOUBLE NOT NULL,
    primary_objective VARCHAR(128) NOT NULL,
    threat_assessment JSON NOT NULL,
    attack_graph JSON NOT NULL,
    explanation JSON NOT NULL,
    url_analysis JSON NULL,
    message_summary JSON NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
"""

UPSERT_INCIDENT_SQL = """
INSERT INTO incidents (
    incident_id,
    created_at,
    submitted_url,
    input_channels,
    risk_score,
    confidence_level,
    confidence_score,
    primary_objective,
    threat_assessment,
    attack_graph,
    explanation,
    url_analysis,
    message_summary
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON DUPLICATE KEY UPDATE
    created_at = VALUES(created_at),
    submitted_url = VALUES(submitted_url),
    input_channels = VALUES(input_channels),
    risk_score = VALUES(risk_score),
    confidence_level = VALUES(confidence_level),
    confidence_score = VALUES(confidence_score),
    primary_objective = VALUES(primary_objective),
    threat_assessment = VALUES(threat_assessment),
    attack_graph = VALUES(attack_graph),
    explanation = VALUES(explanation),
    url_analysis = VALUES(url_analysis),
    message_summary = VALUES(message_summary);
"""

SELECT_INCIDENT_SQL = """
SELECT
    incident_id,
    created_at,
    submitted_url,
    input_channels,
    threat_assessment,
    attack_graph,
    explanation,
    url_analysis,
    message_summary
FROM incidents
WHERE incident_id = %s
LIMIT 1;
"""


def _load_env() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    repo_root = backend_dir.parent
    for candidate in (backend_dir / ".env", repo_root / ".env"):
        if candidate.is_file():
            load_dotenv(dotenv_path=candidate, override=False)


@dataclass(frozen=True)
class MySQLConfig:
    """Configuration for MySQL incident storage."""

    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "root"
    password: str = ""
    database: str = "phishguard"
    strict: bool = False
    connect_timeout: int = 3

    @classmethod
    def from_env(cls) -> MySQLConfig:
        _load_env()
        raw_port = os.getenv("MYSQL_PORT", "3306").strip()
        port = int(raw_port) if raw_port.isdigit() else 3306
        db_name = os.getenv("MYSQL_DATABASE", "phishguard").strip() or "phishguard"
        if not _SAFE_DB_NAME_RE.match(db_name):
            raise ValueError(f"Invalid MYSQL_DATABASE identifier: '{db_name}'.")
        strict = os.getenv("MYSQL_STRICT", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            host=os.getenv("MYSQL_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=port,
            user=os.getenv("MYSQL_USER", "root").strip() or "root",
            password=os.getenv("MYSQL_PASSWORD", ""),
            database=db_name,
            strict=strict,
        )


def _decode_json_field(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        return json.loads(value)
    return value


class IncidentStore:
    """Persists sanitized incident summaries in MySQL with optional memory fallback."""

    def __init__(self, config: MySQLConfig | None = None) -> None:
        self._explicit_config = config
        self._lock = threading.Lock()
        self._memory_store: dict[str, dict[str, Any]] = {}
        self._schema_initialized = False

    def _get_config(self) -> MySQLConfig:
        return self._explicit_config or MySQLConfig.from_env()

    def _connect(self, config: MySQLConfig, *, database: str | None = None) -> Any:
        kwargs: dict[str, Any] = {
            "host": config.host,
            "port": config.port,
            "user": config.user,
            "password": config.password,
            "charset": "utf8mb4",
            "connect_timeout": config.connect_timeout,
            "cursorclass": DictCursor,
            "autocommit": True,
        }
        if database:
            kwargs["database"] = database
        return pymysql.connect(**kwargs)

    def _ensure_schema(self, config: MySQLConfig) -> None:
        if self._schema_initialized:
            return
        with self._connect(config) as conn, conn.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{config.database}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
            )
        with self._connect(config, database=config.database) as conn, conn.cursor() as cur:
            cur.execute(CREATE_INCIDENTS_TABLE_SQL)
        self._schema_initialized = True

    def save_incident(self, report: IncidentReport) -> IncidentReport:
        """Persist sanitized incident summary to MySQL (or memory fallback)."""
        config = self._get_config()
        payload = report.model_dump(mode="json")
        assessment = payload["threat_assessment"]

        try:
            self._ensure_schema(config)
            with self._connect(config, database=config.database) as conn, conn.cursor() as cur:
                cur.execute(
                        UPSERT_INCIDENT_SQL,
                        (
                            payload["incident_id"],
                            payload["created_at"],
                            payload.get("submitted_url"),
                            json.dumps(payload["input_channels"]),
                            int(assessment["risk_score"]),
                            str(assessment["confidence"]["level"]),
                            float(assessment["confidence"]["score"]),
                            str(assessment["attacker_intent"]["primary_objective"]),
                            json.dumps(assessment),
                            json.dumps(payload["attack_graph"]),
                            json.dumps(payload["explanation"]),
                            (
                                json.dumps(payload["url_analysis"])
                                if payload.get("url_analysis") is not None
                                else None
                            ),
                            (
                                json.dumps(payload["message_summary"])
                                if payload.get("message_summary") is not None
                                else None
                            ),
                        ),
                    )
            saved = report.model_copy(update={"persistence_backend": "mysql"})
            with self._lock:
                self._memory_store[report.incident_id] = saved.model_dump(mode="json")
            return saved
        except pymysql.MySQLError as exc:
            if config.strict:
                raise
            logger.warning(
                "MySQL incident persistence unavailable (%s); storing in volatile fallback.",
                type(exc).__name__,
            )
            fallback_note = (
                "MySQL persistence was unavailable; incident summary was retained in "
                "volatile in-memory fallback only."
            )
            limitations = list(report.threat_assessment.limitations)
            if fallback_note not in limitations:
                limitations.append(fallback_note)
            updated_assessment = report.threat_assessment.model_copy(
                update={"limitations": limitations}
            )
            fallback_report = report.model_copy(
                update={
                    "threat_assessment": updated_assessment,
                    "persistence_backend": "memory_fallback",
                }
            )
            with self._lock:
                self._memory_store[report.incident_id] = fallback_report.model_dump(
                    mode="json"
                )
            return fallback_report

    def get_incident(self, incident_id: str) -> IncidentReport | None:
        """Retrieve a previously saved sanitized incident summary by ID."""
        config = self._get_config()
        try:
            self._ensure_schema(config)
            with self._connect(config, database=config.database) as conn, conn.cursor() as cur:
                cur.execute(SELECT_INCIDENT_SQL, (incident_id,))
                row = cur.fetchone()
            if row:
                data = {
                    "incident_id": row["incident_id"],
                    "created_at": row["created_at"],
                    "submitted_url": row.get("submitted_url"),
                    "input_channels": _decode_json_field(row["input_channels"]) or [],
                    "threat_assessment": _decode_json_field(row["threat_assessment"]),
                    "attack_graph": _decode_json_field(row["attack_graph"]),
                    "explanation": _decode_json_field(row["explanation"]),
                    "url_analysis": _decode_json_field(row.get("url_analysis")),
                    "message_summary": _decode_json_field(row.get("message_summary")),
                    "persistence_backend": "mysql",
                }
                return IncidentReport.model_validate(data)
        except pymysql.MySQLError as exc:
            if config.strict:
                raise
            logger.warning(
                "MySQL incident lookup unavailable (%s); checking in-memory fallback.",
                type(exc).__name__,
            )

        with self._lock:
            cached = self._memory_store.get(incident_id)
        return IncidentReport.model_validate(cached) if cached else None

    def clear_memory(self) -> None:
        """Clear in-memory fallback cache (useful for test isolation)."""
        with self._lock:
            self._memory_store.clear()


_DEFAULT_STORE = IncidentStore()


def get_incident_store() -> IncidentStore:
    """Return the shared IncidentStore instance."""
    return _DEFAULT_STORE
