#!/usr/bin/env bash
set -euo pipefail

# Incident b99e58fa-0259-40e1-ab1b-8424859c1483
# Populate SOURCE_IP from live sensor or edge telemetry before execution.
SOURCE_IP="${SOURCE_IP:-<SOURCE_IP_FROM_SENSOR>}"
TARGET_PORT="${TARGET_PORT:-23}"

if [[ "$SOURCE_IP" == "<SOURCE_IP_FROM_SENSOR>" ]]; then
  echo "SOURCE_IP placeholder still set. Update with the hostile source IP before execution." >&2
  exit 1
fi

iptables -I INPUT -s "$SOURCE_IP" -j DROP
if [[ "$TARGET_PORT" -gt 0 ]]; then
  iptables -I INPUT -s "$SOURCE_IP" -p tcp --dport "$TARGET_PORT" -j DROP
  iptables -I INPUT -s "$SOURCE_IP" -p udp --dport "$TARGET_PORT" -j DROP
fi
