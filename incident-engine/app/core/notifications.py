from __future__ import annotations

import json
import logging
import urllib.request
import urllib.error
from typing import Any

from app.database import SessionLocal
from app.models import NotificationWebhook

logger = logging.getLogger(__name__)

SLACK_TEMPLATE = {
    "blocks": [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": "AI-SOC Alert: {disposition} — {ticket_id}"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": "*Risk Score:*\n{risk_score}%"},
                {"type": "mrkdwn", "text": "*Alert Type:*\n{alert_type}"},
                {"type": "mrkdwn", "text": "*Source:*\n{source_ip}"},
                {"type": "mrkdwn", "text": "*Destination:*\n{destination_ip}"},
            ],
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": "*Recommended Action:* {action}"},
        },
    ]
}


def _format_slack(incident: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(SLACK_TEMPLATE)
    score = f"{incident.get('risk_score', 0) * 100:.0f}"
    payload = {
        "text": f"AI-SOC Alert: {incident.get('disposition', 'Unknown')}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"AI-SOC Alert: {incident.get('disposition', 'Unknown')} — {incident.get('ticket_id', '')}"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Risk Score:*\n{score}%"},
                    {"type": "mrkdwn", "text": f"*Alert Type:*\n{incident.get('alert_type', 'unknown')}"},
                    {"type": "mrkdwn", "text": f"*Source:*\n{incident.get('source_ip', '')}"},
                    {"type": "mrkdwn", "text": f"*Destination:*\n{incident.get('destination_ip', '')}"},
                ],
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Recommended Action:* {incident.get('action', 'manual_review')}"},
            },
        ],
    }
    return payload


def dispatch_webhooks(event: str, incident: dict[str, Any]) -> None:
    db = SessionLocal()
    try:
        hooks = db.query(NotificationWebhook).filter(
            NotificationWebhook.events.contains(event)
        ).all()
    except Exception:
        logger.exception("Failed to query webhooks for event %s", event)
        return
    finally:
        db.close()

    if not hooks:
        return

    payload = _format_slack(incident)
    data = json.dumps(payload).encode("utf-8")

    for hook in hooks:
        try:
            req = urllib.request.Request(
                hook.url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10)
            logger.info("Webhook %s notified for event %s", hook.id, event)
        except urllib.error.HTTPError as e:
            logger.warning("Webhook %s returned HTTP %s", hook.id, e.code)
        except Exception:
            logger.exception("Webhook %s dispatch failed", hook.id)
