from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

_DEFAULT_DB_DIR = Path(__file__).resolve().parent / "output_artifacts"
_DEFAULT_DB_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{_DEFAULT_DB_DIR / 'incidents.db'}",
)

engine = create_engine(DATABASE_URL, echo=False, pool_pre_ping=True)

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
