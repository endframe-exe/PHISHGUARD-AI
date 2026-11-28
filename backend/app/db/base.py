"""SQLAlchemy declarative base and engine/session factory.

Reads MySQL connection parameters from environment variables (or .env) and
builds a synchronous pymysql-backed engine for MySQL 8.4.

The module exposes:
  - ``Base``       – declarative base for all ORM models
  - ``get_engine`` – lazily creates and caches the Engine
  - ``SessionLocal`` – scoped session factory (call ``SessionLocal()`` for a session)
  - ``DATABASE_URL`` property built from env
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

# ---------------------------------------------------------------------------
# Load .env from backend/ or repo root (never override already-set vars).
# ---------------------------------------------------------------------------
_backend_dir = Path(__file__).resolve().parents[2]
for _candidate in (_backend_dir / ".env", _backend_dir.parent / ".env"):
    if _candidate.is_file():
        load_dotenv(dotenv_path=_candidate, override=False)


def _build_database_url() -> str:
    """Return ``DATABASE_URL`` if set, otherwise build a ``mysql+pymysql://`` DSN."""
    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        return explicit_url
    host = os.getenv("MYSQL_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = os.getenv("MYSQL_PORT", "3306").strip() or "3306"
    user = os.getenv("MYSQL_USER", "root").strip() or "root"
    password = os.getenv("MYSQL_PASSWORD", "")
    database = os.getenv("MYSQL_DATABASE", "phishguard").strip() or "phishguard"
    return f"mysql+pymysql://{user}:{password}@{host}:{port}/{database}?charset=utf8mb4"


DATABASE_URL: str = _build_database_url()


class Base(DeclarativeBase):
    """Shared declarative base for all PhishGuard ORM models."""


_engine = None


def get_engine():
    """Lazily create and cache the SQLAlchemy Engine."""
    global _engine
    if _engine is None:
        _engine = create_engine(
            DATABASE_URL,
            pool_pre_ping=True,
            pool_recycle=3600,
            echo=False,
        )
    return _engine


SessionLocal = sessionmaker(bind=None)  # bind set lazily via get_engine()
