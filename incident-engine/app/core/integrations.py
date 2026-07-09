from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

logger = logging.getLogger(__name__)

M365_AUTH_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
M365_API_URL = "https://api.security.microsoft.com/api/alerts"


def _check_m365(config: dict[str, Any]) -> tuple[bool, str]:
    tenant = config.get("tenant_id", "")
    client = config.get("client_id", "")
    secret = config.get("client_secret", "")
    if not tenant or not client or not secret:
        return False, "M365 Defender not configured (tenant_id, client_id, client_secret required)"
    return True, "M365 Defender configured"


def _sync_m365(config: dict[str, Any]) -> tuple[int, str]:
    tenant = config.get("tenant_id", "")
    client = config.get("client_id", "")
    secret = config.get("client_secret", "")
    try:
        token_data = urllib.parse.urlencode({
            "client_id": client,
            "client_secret": secret,
            "scope": "https://api.security.microsoft.com/.default",
            "grant_type": "client_credentials",
        }).encode()
        token_req = urllib.request.Request(
            M365_AUTH_URL.format(tenant_id=tenant),
            data=token_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        token_resp = urllib.request.urlopen(token_req, timeout=15)
        token = json.loads(token_resp.read()).get("access_token", "")

        alert_req = urllib.request.Request(
            M365_API_URL,
            headers={"Authorization": f"Bearer {token}"},
        )
        alert_resp = urllib.request.urlopen(alert_req, timeout=15)
        alerts = json.loads(alert_resp.read()).get("value", [])
        return len(alerts), f"Fetched {len(alerts)} alerts from M365 Defender"
    except Exception as e:
        logger.warning("M365 sync failed: %s", e)
        return 0, f"M365 sync failed: {e}"


def _check_google_workspace(config: dict[str, Any]) -> tuple[bool, str]:
    sa = config.get("service_account_json", "")
    if not sa:
        return False, "Google Workspace not configured (service_account_json required)"
    return True, "Google Workspace configured"


def _sync_google_workspace(config: dict[str, Any]) -> tuple[int, str]:
    return 0, "Google Workspace sync requires service account credentials — see config"


def _check_sentinelone(config: dict[str, Any]) -> tuple[bool, str]:
    url = config.get("api_url", "")
    token = config.get("api_token", "")
    if not url or not token:
        return False, "SentinelOne not configured (api_url, api_token required)"
    return True, "SentinelOne configured"


def _sync_sentinelone(config: dict[str, Any]) -> tuple[int, str]:
    url = config.get("api_url", "")
    token = config.get("api_token", "")
    try:
        req = urllib.request.Request(
            f"{url}/web/api/v2.1/threats?limit=10",
            headers={"Authorization": f"ApiToken {token}"},
        )
        resp = urllib.request.urlopen(req, timeout=15)
        data = json.loads(resp.read())
        threats = data.get("data", [])
        return len(threats), f"Fetched {len(threats)} threats from SentinelOne"
    except Exception as e:
        return 0, f"SentinelOne sync failed: {e}"


def _check_crowdstrike(config: dict[str, Any]) -> tuple[bool, str]:
    cid = config.get("client_id", "")
    secret = config.get("client_secret", "")
    if not cid or not secret:
        return False, "CrowdStrike not configured (client_id, client_secret required)"
    return True, "CrowdStrike configured"


def _sync_crowdstrike(config: dict[str, Any]) -> tuple[int, str]:
    return 0, "CrowdStrike sync requires API credentials — see config"


PROVIDER_CHECK = {
    "m365_defender": _check_m365,
    "google_workspace": _check_google_workspace,
    "sentinelone": _check_sentinelone,
    "crowdstrike": _check_crowdstrike,
}

PROVIDER_SYNC = {
    "m365_defender": _sync_m365,
    "google_workspace": _sync_google_workspace,
    "sentinelone": _sync_sentinelone,
    "crowdstrike": _sync_crowdstrike,
}
