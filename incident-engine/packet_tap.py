#!/usr/bin/env python3
"""
packet_tap.py — Live VMnet8 sensor for the AI-SOC Analyst pipeline.

Sniffs the VMware VMnet8 interface using Scapy, extracts network telemetry
from packets destined for the Metasploitable2 target, and streams them to
the FastAPI /api/v1/analyze endpoint in real-time.

Requirements:
  - Scapy (pip install scapy)
  - Npcap with WinPcap API compatibility mode (Windows)
  - Administrator / root privileges for raw socket access

Usage:
    python packet_tap.py
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from typing import Any

import socket as socklib

from scapy.all import conf, get_if_list, show_interfaces, sniff
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

# ── Configuration ────────────────────────────────────────────────────

TARGET_IP = "192.168.80.129"       # Metasploitable2 IP on VMnet8
INTERFACE = "VMnet8"                # VMware host-only / NAT interface name (substring)
API_ENDPOINT = "http://localhost:8000/api/v1/analyze"
PACKET_COUNT = 0                     # 0 = infinite
TIMEOUT_SEC = None                   # None = run until Ctrl+C

# Port-to-service mapping (subset of common attack surfaces)
PORT_SERVICE_MAP: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpc",
    135: "epmap",
    139: "netbios_ssn",
    143: "imap4",
    443: "https",
    445: "microsoft_ds",
    993: "imaps",
    995: "pop3s",
    1433: "ms_sql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6000: "x11",
    6379: "redis",
    8080: "http_proxy",
    27017: "mongodb",
}

# ── Logging ──────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("packet_tap")


# ── Flag / Alert Classification ──────────────────────────────────────

def classify_tcp_flags(tcp_flags: str) -> str:
    """Map Scapy TCP flags string to an NSL-KDD connection flag symbol."""
    if tcp_flags == "S":
        return "S0"
    if "S" in tcp_flags and "A" in tcp_flags:
        return "SF"
    if "R" in tcp_flags:
        return "REJ"
    if "F" in tcp_flags:
        return "SF"
    return "SF"


def determine_alert_type(tcp_flags: str) -> str:
    """Classify the packet's intent based on TCP flags alone."""
    if tcp_flags == "S":
        return "network_scan"
    return "dos"


def get_service(dport: int) -> str:
    """Map a destination port number to a human-readable service label."""
    return PORT_SERVICE_MAP.get(dport, "other")


# ── Packet Handler ───────────────────────────────────────────────────

def handle_packet(packet: Packet) -> None:
    """Process a single captured packet and forward it to the API."""
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    if ip_layer.dst != TARGET_IP:
        return

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    protocol = "other"
    service = "other"
    src_bytes = 0
    alert_type = "dos"
    tcp_flags_str = "SF"
    dst_port = 0

    if packet.haslayer(TCP):
        protocol = "tcp"
        tcp_layer = packet[TCP]
        dst_port = tcp_layer.dport
        service = get_service(dst_port)
        tcp_flags_str = tcp_layer.sprintf("%flags%")
        src_bytes = len(bytes(tcp_layer.payload))
        alert_type = determine_alert_type(tcp_flags_str)

    elif packet.haslayer(UDP):
        protocol = "udp"
        udp_layer = packet[UDP]
        dst_port = udp_layer.dport
        service = get_service(dst_port)
        src_bytes = len(bytes(udp_layer.payload))

    elif packet.haslayer(ICMP):
        protocol = "icmp"
        icmp_layer = packet[ICMP]
        src_bytes = len(bytes(icmp_layer.payload))

    flag = classify_tcp_flags(tcp_flags_str) if protocol == "tcp" else "SF"

    log_data: dict[str, Any] = {
        "protocol": protocol,
        "service": service,
        "flag": flag,
        "src_bytes": src_bytes,
    }

    payload = {
        "ticket_id": f"INC-{int(time.time() * 1000)}",
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "alert_type": alert_type,
        "log_data": log_data,
    }

    _send_to_api(payload)


def _send_to_api(payload: dict[str, Any]) -> None:
    """POST the incident payload to the FastAPI endpoint (0.5s timeout)."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        API_ENDPOINT,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=0.5)
        p = payload
        logger.info(
            "Sent  ticket=%-24s  src=%-15s  type=%-12s  proto=%-4s  svc=%-12s  flags=%s",
            p["ticket_id"], p["source_ip"], p["alert_type"],
            p["log_data"]["protocol"], p["log_data"]["service"],
            p["log_data"]["flag"],
        )
    except urllib.error.HTTPError as e:
        logger.warning("API HTTP %d for ticket=%s", e.code, payload["ticket_id"])
    except Exception:
        pass  # silent drop — never block the capture loop


# ── Main ─────────────────────────────────────────────────────────────

def main() -> None:
    print("=" * 64)
    print("  AI-SOC Analyst \u2014 Packet Tap (VMnet8 Live Sensor)")
    print("=" * 64)
    print(f"  Target IP . . . . . . . . . . . . . .  {TARGET_IP}")
    print(f"  Interface  . . . . . . . . . . . . . .  {INTERFACE}")
    print(f"  API Endpoint . . . . . . . . . . . . .  {API_ENDPOINT}")
    print()

    print("  Available network interfaces (Scapy):")
    print("  " + "-" * 56)
    show_interfaces()
    print("  " + "-" * 56)
    print()

    # Resolve interface: substring match on name or display index
    iface = None
    display_names = get_if_list()
    for idx, iface_obj in conf.ifaces.items():
        name = iface_obj.name
        if INTERFACE.lower() in name.lower():
            iface = iface_obj
            break
        try:
            if int(INTERFACE) == display_names.index(name):
                iface = iface_obj
                break
        except (ValueError, IndexError):
            pass

    if iface is None:
        print(f"  ERROR: Interface matching '{INTERFACE}' not found.")
        print("  Use one of the full names or display index numbers shown above.")
        return

    print(f"  Resolved interface: [{iface.index}] {iface.network_name}")
    print(f"  Sniffing (Ctrl+C to stop)...")
    print()

    sniff(
        iface=iface,
        filter=f"ip dst {TARGET_IP}",
        prn=handle_packet,
        store=False,
        count=PACKET_COUNT,
        timeout=TIMEOUT_SEC,
    )


if __name__ == "__main__":
    main()
