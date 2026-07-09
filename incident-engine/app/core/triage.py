from __future__ import annotations

import logging
from typing import Any

from app.database import SessionLocal
from app.models import TriageRule

logger = logging.getLogger(__name__)


def evaluate_rules(incident: dict[str, Any]) -> tuple[str, int]:
    """Run incident through all enabled triage rules. Returns (assigned_team, priority)."""
    db = SessionLocal()
    try:
        rules = db.query(TriageRule).filter(TriageRule.enabled == True).all()  # noqa: E712
    except Exception:
        logger.exception("Failed to query triage rules")
        return ("", 0)
    finally:
        db.close()

    for rule in rules:
        if _matches(rule.conditions, incident):
            logger.info(
                "Rule '%s' matched incident %s -> team=%s priority=%d",
                rule.name,
                incident.get("ticket_id", ""),
                rule.assign_team,
                rule.priority,
            )
            return (rule.assign_team or "", rule.priority or 0)

    return ("", 0)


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
