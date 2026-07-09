from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_

from app.database import SessionLocal
from app.models import Incident, IncidentGroup

logger = logging.getLogger(__name__)


def find_or_create_group(
    source_ip: str,
    alert_type: str,
    strategy: str = "source_ip",
    time_window_minutes: int = 60,
) -> int | None:
    db = SessionLocal()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=time_window_minutes)
        group_key = f"{strategy}:{source_ip}:{alert_type}"

        existing = db.query(IncidentGroup).filter(
            IncidentGroup.name == group_key,
            IncidentGroup.created_at >= cutoff,
        ).first()
        if existing:
            return existing.id

        group = IncidentGroup(
            name=group_key,
            strategy=strategy,
            time_window_minutes=time_window_minutes,
        )
        db.add(group)
        db.commit()
        db.refresh(group)
        return group.id
    except Exception:
        logger.exception("Failed to find/create group")
        return None
    finally:
        db.close()
