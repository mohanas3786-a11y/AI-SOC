from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from app.database import SessionLocal
from app.models import SuppressionRule

logger = logging.getLogger(__name__)


def _matches(conditions: dict[str, Any], incident: dict[str, Any]) -> bool:
    for field, expected in conditions.items():
        actual = incident.get(field)
        if isinstance(expected, dict):
            op = next(iter(expected))
            val = expected[op]
            if op == "gte" and not (actual is not None and actual >= val):
                return False
            if op == "lte" and not (actual is not None and actual <= val):
                return False
            if op == "in" and actual not in val:
                return False
        elif actual != expected:
            return False
    return True


def evaluate_suppression(incident: dict[str, Any]) -> tuple[bool, str]:
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        rules = db.query(SuppressionRule).filter(
            SuppressionRule.enabled == True,  # noqa: E712
        ).all()
    except Exception:
        logger.exception("Failed to query suppression rules")
        return False, ""
    finally:
        db.close()

    for rule in rules:
        if rule.expires_at and now.replace(tzinfo=None) > rule.expires_at:
            continue
        if _matches(rule.conditions, incident):
            reason = rule.reason or f"Suppressed by rule '{rule.name}'"
            logger.info(
                "Suppression rule '%s' matched %s: %s",
                rule.name, incident.get("ticket_id", ""), reason,
            )
            return True, reason

    return False, ""
