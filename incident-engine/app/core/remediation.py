from __future__ import annotations

import logging
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

PFSENSE_API_URL = os.getenv("PFSENSE_API_URL", "")
PFSENSE_API_KEY = os.getenv("PFSENSE_API_KEY", "")
UNIFI_API_URL = os.getenv("UNIFI_API_URL", "")
UNIFI_API_KEY = os.getenv("UNIFI_API_KEY", "")
AUTO_BLOCK_THRESHOLD = float(os.getenv("AUTO_BLOCK_THRESHOLD", "0.7"))


def block_ip_netsh(ip: str) -> tuple[bool, str]:
    """Block an IP using Windows netsh advfirewall."""
    rule_name = f"AI-SOC Block {ip}"
    check = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
        capture_output=True, text=True, timeout=10,
    )
    if "No rules match" not in check.stdout:
        return True, f"IP {ip} already blocked"

    result = subprocess.run(
        [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
            "enable=yes",
        ],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode == 0:
        return True, f"Blocked {ip} via netsh"
    return False, f"netsh failed: {result.stderr.strip()}"


def unblock_ip_netsh(ip: str) -> tuple[bool, str]:
    rule_name = f"AI-SOC Block {ip}"
    result = subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode == 0:
        return True, f"Unblocked {ip} via netsh"
    return False, f"netsh unblock failed: {result.stderr.strip()}"


def block_ip_iptables(ip: str) -> tuple[bool, str]:
    if sys.platform != "linux":
        return False, "iptables not available on this platform"
    result = subprocess.run(
        ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode == 0:
        return True, f"IP {ip} already blocked via iptables"

    result = subprocess.run(
        ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode == 0:
        return True, f"Blocked {ip} via iptables"
    return False, f"iptables failed: {result.stderr.strip()}"


def unblock_ip_iptables(ip: str) -> tuple[bool, str]:
    if sys.platform != "linux":
        return False, "iptables not available"
    result = subprocess.run(
        ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode == 0:
        return True, f"Unblocked {ip} via iptables"
    return False, f"iptables unblock failed: {result.stderr.strip()}"


def block_ip_pfsense(ip: str) -> tuple[bool, str]:
    if not PFSENSE_API_URL:
        return False, "pfSense API not configured"
    import urllib.request
    import json
    url = f"{PFSENSE_API_URL}/api/v1/firewall/rule"
    payload = json.dumps({
        "interface": "wan",
        "protocol": "any",
        "source": ip,
        "action": "block",
        "descr": f"AI-SOC auto-block {datetime.now(timezone.utc).isoformat()}",
    }).encode()
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {PFSENSE_API_KEY}"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=15)
        return True, f"Blocked {ip} via pfSense"
    except Exception as e:
        return False, f"pfSense API failed: {e}"


def unblock_ip_pfsense(ip: str) -> tuple[bool, str]:
    return False, "pfSense auto-unblock not implemented"


def block_ip_unifi(ip: str) -> tuple[bool, str]:
    if not UNIFI_API_URL:
        return False, "UniFi API not configured"
    import urllib.request
    import json
    url = f"{UNIFI_API_URL}/api/s/default/cmd"
    payload = json.dumps({
        "cmd": "block-sta",
        "mac": ip,
    }).encode()
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json", "Cookie": f"unificookie={UNIFI_API_KEY}"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=15)
        return True, f"Blocked {ip} via UniFi"
    except Exception as e:
        return False, f"UniFi API failed: {e}"


def unblock_ip_unifi(ip: str) -> tuple[bool, str]:
    return False, "UniFi auto-unblock not implemented"


BACKENDS = [
    ("netsh", block_ip_netsh, unblock_ip_netsh),
    ("iptables", block_ip_iptables, unblock_ip_iptables),
    ("pfsense", block_ip_pfsense, unblock_ip_pfsense),
    ("unifi", block_ip_unifi, unblock_ip_unifi),
]


def block_ip(
    ip: str,
    reason: str = "",
    duration_minutes: int = 1440,
    ticket_id: str | None = None,
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for name, blocker, _ in BACKENDS:
        success, msg = blocker(ip)
        results.append({"backend": name, "success": success, "message": msg})
        if success:
            logger.info("Blocked %s via %s: %s", ip, name, msg)
            break

    expiry = (datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)).isoformat()
    return {
        "status": "blocked" if any(r["success"] for r in results) else "failed",
        "ip_address": ip,
        "results": results,
        "expires_at": expiry,
    }


def unblock_ip(ip: str) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for name, _, unblocker in BACKENDS:
        success, msg = unblocker(ip)
        results.append({"backend": name, "success": success, "message": msg})
        if success:
            logger.info("Unblocked %s via %s: %s", ip, name, msg)
            break

    return {
        "status": "unblocked" if any(r["success"] for r in results) else "failed",
        "ip_address": ip,
        "results": results,
    }


def auto_block_on_threat(incident: dict[str, Any]) -> dict[str, Any] | None:
    risk = incident.get("risk_score", 0)
    if risk >= AUTO_BLOCK_THRESHOLD:
        logger.info(
            "Auto-block triggered for %s (risk=%.4f >= %.2f)",
            incident.get("ticket_id", ""), risk, AUTO_BLOCK_THRESHOLD,
        )
        return block_ip(
            ip=incident.get("source_ip", ""),
            reason=f"Auto-block: {incident.get('alert_type', '')} risk={risk:.4f}",
            duration_minutes=60,
            ticket_id=incident.get("ticket_id"),
        )
    return None
