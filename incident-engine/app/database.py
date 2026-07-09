from __future__ import annotations

import os
from typing import Any
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

_DEFAULT_DB_DIR = Path(__file__).resolve().parent / "output_artifacts"
_DEFAULT_DB_DIR.mkdir(parents=True, exist_ok=True)

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()

# -- Database URL -------------------------------------------------------------
# Production defaults to PostgreSQL; dev/test fall back to SQLite.
# A custom DATABASE_URL always takes precedence over the environment default.

if ENVIRONMENT == "production":
    DATABASE_URL = os.getenv(
        "DATABASE_URL",
        "postgresql://soc:password@localhost:5432/soc_analyst",
    )
else:
    DATABASE_URL = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{_DEFAULT_DB_DIR / 'incidents.db'}",
    )

# -- Connection pool settings (per environment) -------------------------------
# PostgreSQL benefits from a larger pool; dev/test keep it small.
# TODO: Use SQLAlchemy's asyncpg or psycopg2 pool for production PostgreSQL.

_POOL_KW: dict[str, Any] = {}
if "sqlite" not in DATABASE_URL:
    if ENVIRONMENT == "production":
        _POOL_KW = {"pool_size": 20, "max_overflow": 30, "pool_recycle": 3600}
    elif ENVIRONMENT == "test":
        _POOL_KW = {"pool_size": 2, "max_overflow": 5}
    else:
        _POOL_KW = {"pool_size": 5, "max_overflow": 10}

engine = create_engine(
    DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
    **_POOL_KW,
)

# -- SQLite optimisations (only apply to SQLite connections) ------------------

if "sqlite" in DATABASE_URL:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        import sqlite3
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from app.models import AlertChannel, BlockedIP, EnrichmentCache, ExternalIntegration, Incident, IncidentGroup, IncidentNote, NotificationWebhook, PlaybookArtifact, Report, SOCUser, SuppressionRule, TriageRule, UserPreferences  # noqa: F401
    Base.metadata.create_all(bind=engine)
