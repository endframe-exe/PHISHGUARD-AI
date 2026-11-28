"""Alembic env.py – wired to PhishGuard SQLAlchemy models and env-based DB URL."""

from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import engine_from_config, pool

from alembic import context

# ---------------------------------------------------------------------------
# Ensure the backend package is importable
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Load .env
_backend_dir = Path(__file__).resolve().parents[1]
for _env in (_backend_dir / ".env", _backend_dir.parent / ".env"):
    if _env.is_file():
        load_dotenv(dotenv_path=_env, override=False)

# ---------------------------------------------------------------------------
# Alembic Config object
# ---------------------------------------------------------------------------
config = context.config

# Override sqlalchemy.url from DATABASE_URL (or MYSQL_* fallback) in backend/.env
_database_url = os.getenv("DATABASE_URL", "").strip()
if not _database_url:
    _host = os.getenv("MYSQL_HOST", "127.0.0.1").strip() or "127.0.0.1"
    _port = os.getenv("MYSQL_PORT", "3306").strip() or "3306"
    _user = os.getenv("MYSQL_USER", "root").strip() or "root"
    _password = os.getenv("MYSQL_PASSWORD", "")
    _database = os.getenv("MYSQL_DATABASE", "phishguard").strip() or "phishguard"
    _database_url = f"mysql+pymysql://{_user}:{_password}@{_host}:{_port}/{_database}?charset=utf8mb4"
config.set_main_option("sqlalchemy.url", _database_url.replace("%", "%%"))

# Python logging
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# ---------------------------------------------------------------------------
# Import all models so autogenerate can detect them
# ---------------------------------------------------------------------------
from app.db.base import Base
from app.db.models import (  # noqa: F401
    Brand,
    BrandAsset,
    BrandDomain,
    ModelMetadata,
    PhishingReport,
    Scan,
    ScanEvidence,
    ScanInput,
    ThreatIndicator,
    User,
)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (SQL script output, no live DB)."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode (live DB connection)."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
