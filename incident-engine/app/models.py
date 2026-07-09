from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ticket_id = Column(String(64), unique=True, nullable=False, index=True)
    source_ip = Column(String(45), nullable=False)
    destination_ip = Column(String(45), nullable=False)
    alert_type = Column(String(64), nullable=False)
    risk_score = Column(Float, default=0.0)
    disposition = Column(String(32), default="Normal")
    status = Column(String(32), default="new", index=True)
    assigned_team = Column(String(64), default="", index=True)
    priority = Column(Integer, default=0, index=True)
    top_contributing_factors = Column(JSON, default={})
    enrichment_data = Column(JSON, default={})
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    playbook_artifacts = relationship("PlaybookArtifact", back_populates="incident", cascade="all, delete-orphan")
    notes = relationship("IncidentNote", back_populates="incident", cascade="all, delete-orphan", order_by="IncidentNote.created_at.desc()")


class PlaybookArtifact(Base):
    __tablename__ = "playbook_artifacts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ticket_id = Column(String(64), ForeignKey("incidents.ticket_id"), nullable=False, index=True)
    file_name = Column(String(256), nullable=False)
    file_type = Column(String(32), nullable=False)
    playbook_type = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("Incident", back_populates="playbook_artifacts")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ticket_id = Column(String(64), ForeignKey("incidents.ticket_id"), nullable=False, index=True)
    content = Column(Text, nullable=False)
    author = Column(String(128), default="analyst")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("Incident", back_populates="notes")


class NotificationWebhook(Base):
    __tablename__ = "notification_webhooks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    url = Column(String(512), nullable=False)
    events = Column(JSON, default=["threat"])
    label = Column(String(128), default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class TriageRule(Base):
    __tablename__ = "triage_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    conditions = Column(JSON, nullable=False, default={})
    assign_team = Column(String(64), default="")
    priority = Column(Integer, default=0)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class EnrichmentCache(Base):
    __tablename__ = "enrichment_cache"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key = Column(String(256), nullable=False, index=True, unique=True)
    provider = Column(String(64), nullable=False)
    result = Column(JSON, default={})
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=True)
