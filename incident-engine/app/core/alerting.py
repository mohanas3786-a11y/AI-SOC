from __future__ import annotations

import base64
import json
import logging
import os
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from email.mime.text import MIMEText
from typing import Any

logger = logging.getLogger(__name__)


def _config(key: str, channel_config: dict[str, Any] | None = None, default: str = "") -> str:
    if channel_config:
        val = channel_config.get(key)
        if val:
            return str(val)
    env_key = key.upper()
    return os.getenv(env_key, default)


def _format_message(incident: dict[str, Any], channel: str) -> str:
    ticket = incident.get("ticket_id", "N/A")
    disp = incident.get("disposition", "Unknown")
    score = f"{incident.get('risk_score', 0) * 100:.0f}%"
    atype = incident.get("alert_type", "unknown")
    src = incident.get("source_ip", "")
    dst = incident.get("destination_ip", "")
    action = incident.get("action", "manual_review")

    if channel == "email":
        return (
            f"AI-SOC Alert: {disp} - {ticket}\n\n"
            f"Risk Score: {score}\n"
            f"Alert Type: {atype}\n"
            f"Source: {src} -> Destination: {dst}\n"
            f"Recommended Action: {action}\n"
        )
    elif channel == "sms":
        return f"AI-SOC {disp}: {ticket} | {score} risk | {atype} | {src}->{dst}"
    elif channel == "telegram":
        return (
            f"\U0001f6a8 *AI-SOC Alert: {disp}* \u2014 {ticket}\n"
            f"*Risk Score:* {score}\n"
            f"*Alert Type:* {atype}\n"
            f"*Source:* {src} \u2192 *Destination:* {dst}\n"
            f"*Action:* {action}"
        )
    return json.dumps(incident, indent=2)


def send_email_alert(
    to: str,
    incident: dict[str, Any],
    config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    host = _config("smtp_host", config)
    port = int(_config("smtp_port", config, "587"))
    user = _config("smtp_user", config)
    pwd = _config("smtp_pass", config)
    from_addr = _config("smtp_from", config, "ai-soc@localhost")

    if not host or not user:
        return False, "SMTP not configured — set smtp_host/smtp_user or SMTP_HOST/SMTP_USER env"

    body = _format_message(incident, "email")
    subject = f"AI-SOC Alert: {incident.get('disposition', 'Unknown')} - {incident.get('ticket_id', '')}"

    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = from_addr
        msg["To"] = to

        ctx = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.starttls(context=ctx)
            server.login(user, pwd)
            server.sendmail(from_addr, [to], msg.as_string())
        return True, f"Email sent to {to}"
    except Exception as e:
        return False, f"Email failed: {e}"


def send_sms(
    to: str,
    incident: dict[str, Any],
    config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    sid = _config("twilio_account_sid", config)
    token = _config("twilio_auth_token", config)
    from_num = _config("twilio_from", config)

    if not sid or not token or not from_num:
        return False, "Twilio not configured — set twilio_account_sid/twilio_auth_token/twilio_from or env vars"

    body = _format_message(incident, "sms")
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    data = urllib.parse.urlencode({"From": from_num, "To": to, "Body": body}).encode()
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()

    try:
        req = urllib.request.Request(
            url, data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {auth}",
            },
            method="POST",
        )
        urllib.request.urlopen(req, timeout=15)
        return True, f"SMS sent to {to}"
    except Exception as e:
        return False, f"SMS failed: {e}"


def send_telegram(
    chat_id: str,
    incident: dict[str, Any],
    config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    token = _config("telegram_bot_token", config)
    if not token:
        return False, "Telegram bot not configured — set telegram_bot_token or TELEGRAM_BOT_TOKEN env"

    text = _format_message(incident, "telegram")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode()

    try:
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=15)
        return True, f"Telegram message sent to {chat_id}"
    except Exception as e:
        return False, f"Telegram failed: {e}"


PROVIDER_DISPATCH = {
    "email": send_email_alert,
    "sms": send_sms,
    "telegram": send_telegram,
}
