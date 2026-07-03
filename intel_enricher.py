from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
import sys
from typing import Any


REPUTATION_SERVICE_SIGNALS = {
    "ftp": "Legacy file transfer service often targeted for credential abuse.",
    "telnet": "Cleartext remote administration service with elevated credential theft risk.",
    "imap": "Mail access protocol frequently abused during account takeover attempts.",
    "private": "Unclassified private service can mask custom lateral movement or denial activity.",
}

REPUTATION_FLAG_SIGNALS = {
    "rej": "Connection resets indicate repeated failed probes or denied access attempts.",
    "s0": "Half-open or failed connections can align with scan or denial patterns.",
    "rstr": "Abrupt responder resets may indicate service instability or hostile probing.",
}


def _coerce_alert_dict(ticket_data: Any) -> dict[str, Any]:
    if isinstance(ticket_data, Mapping):
        return dict(ticket_data)
    if is_dataclass(ticket_data):
        return asdict(ticket_data)
    if hasattr(ticket_data, "__dict__"):
        return dict(vars(ticket_data))
    raise TypeError("ticket_data must be a mapping, dataclass instance, or attribute-bearing object.")


def _extract_top_features(alert: dict[str, Any]) -> list[str]:
    indicators = alert.get("root_cause_indicators", [])
    feature_names: list[str] = []
    for item in indicators:
        if isinstance(item, Mapping):
            feature_name = str(item.get("feature", "")).strip()
            if feature_name:
                feature_names.append(feature_name)
    return feature_names


def _traffic_context(alert: dict[str, Any]) -> dict[str, Any]:
    context = alert.get("traffic_context", {})
    if isinstance(context, Mapping):
        return dict(context)
    return {}


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def map_to_mitre(alert: dict[str, Any]) -> dict[str, Any]:
    feature_names = set(_extract_top_features(alert))
    context = _traffic_context(alert)

    diff_srv_rate = _to_float(context.get("diff_srv_rate"))
    dst_host_diff_srv_rate = _to_float(context.get("dst_host_diff_srv_rate"))
    count = _to_float(context.get("count"))
    srv_count = _to_float(context.get("srv_count"))
    serror_rate = _to_float(context.get("serror_rate"))
    num_failed_logins = _to_float(context.get("num_failed_logins"))
    root_shell = _to_float(context.get("root_shell"))
    su_attempted = _to_float(context.get("su_attempted"))

    if (
        {"diff_srv_rate", "dst_host_diff_srv_rate"} & feature_names
        or diff_srv_rate >= 0.50
        or dst_host_diff_srv_rate >= 0.50
    ):
        return {
            "tactic": "Discovery",
            "tactic_id": "TA0007",
            "technique": "Network Service Scanning",
            "technique_id": "T1046",
            "related_technique": "Active Scanning (T1595)",
            "rationale": "Service diversity indicators suggest reconnaissance across multiple network services.",
        }

    if (
        {"count", "srv_count", "serror_rate"} & feature_names
        or count >= 150
        or srv_count >= 100
        or serror_rate >= 0.70
    ):
        return {
            "tactic": "Impact",
            "tactic_id": "TA0040",
            "technique": "Network Denial of Service",
            "technique_id": "T1498",
            "related_technique": None,
            "rationale": "High connection volume and error rates align with service degradation or flooding behavior.",
        }

    if num_failed_logins > 0:
        return {
            "tactic": "Initial Access",
            "tactic_id": "TA0001",
            "technique": "Brute Force",
            "technique_id": "T1110",
            "related_technique": None,
            "rationale": "Observed failed login activity is consistent with credential guessing or password spraying.",
        }

    if root_shell > 0 or su_attempted > 0:
        return {
            "tactic": "Privilege Escalation",
            "tactic_id": "TA0004",
            "technique": "Exploitation for Privilege Escalation",
            "technique_id": "T1068",
            "related_technique": None,
            "rationale": "Privilege manipulation indicators suggest an attempt to obtain elevated execution rights.",
        }

    return {
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "technique": "Application Layer Protocol",
        "technique_id": "T1071",
        "related_technique": None,
        "rationale": "Fallback mapping used because the alert did not strongly match a narrower deterministic behavior family.",
    }


def simulate_threat_intel_lookup(alert: dict[str, Any]) -> dict[str, Any]:
    context = _traffic_context(alert)
    service = str(alert.get("service_type", context.get("service", "unknown"))).strip().lower()
    flag = str(alert.get("flag", context.get("flag", "unknown"))).strip().lower()
    num_failed_logins = _to_float(context.get("num_failed_logins"))
    is_guest_login = _to_float(context.get("is_guest_login"))
    logged_in = _to_float(context.get("logged_in"))

    matches: list[str] = []
    severity_points = 0

    if service in REPUTATION_SERVICE_SIGNALS:
        matches.append(REPUTATION_SERVICE_SIGNALS[service])
        severity_points += 1

    if flag in REPUTATION_FLAG_SIGNALS:
        matches.append(REPUTATION_FLAG_SIGNALS[flag])
        severity_points += 1

    if service == "ftp" and (is_guest_login > 0 or num_failed_logins > 0):
        matches.append("Anonymous or failed FTP authentication attempt resembles weak-account abuse.")
        severity_points += 2

    if service == "telnet" and logged_in == 0:
        matches.append("Unauthenticated Telnet activity is highly anomalous for production use.")
        severity_points += 2

    return {
        "service": service,
        "flag": flag,
        "matches": matches,
        "severity_points": severity_points,
    }


def _derive_severity(alert: dict[str, Any], mitre_mapping: dict[str, Any], intel_lookup: dict[str, Any]) -> str:
    disposition = str(alert.get("security_disposition_tier", "Normal"))
    risk_score = _to_float(alert.get("risk_score"))
    context = _traffic_context(alert)

    score = intel_lookup["severity_points"]
    if disposition == "Threat":
        score += 3
    elif disposition == "Suspicious":
        score += 2

    score += 2 if risk_score >= 0.95 else 1 if risk_score >= 0.70 else 0

    if mitre_mapping["technique_id"] in {"T1498", "T1110", "T1068"}:
        score += 1

    if _to_float(context.get("root_shell")) > 0 or _to_float(context.get("su_attempted")) > 0:
        score += 2

    if score >= 7:
        return "Critical"
    if score >= 5:
        return "High"
    if score >= 3:
        return "Medium"
    return "Low"


def enrich_incident(ticket_data: Any) -> dict[str, Any]:
    alert = _coerce_alert_dict(ticket_data)
    mitre_mapping = map_to_mitre(alert)
    intel_lookup = simulate_threat_intel_lookup(alert)
    threat_intel_severity = _derive_severity(alert, mitre_mapping, intel_lookup)

    return {
        "mitre_mapping": mitre_mapping,
        "threat_intel_severity": threat_intel_severity,
        "intel_lookup": intel_lookup,
    }


def render_threat_intel_markdown(enrichment: Mapping[str, Any]) -> str:
    mitre_mapping = dict(enrichment.get("mitre_mapping", {}))
    intel_lookup = dict(enrichment.get("intel_lookup", {}))
    matches = intel_lookup.get("matches", [])
    related_technique = mitre_mapping.get("related_technique")

    lines = [
        "### \U0001F310 Threat Intelligence & MITRE ATT&CK Alignment",
        "",
        f"**Threat Intel Severity:** `{enrichment.get('threat_intel_severity', 'Unknown')}`",
        f"**Mapped Tactic:** `{mitre_mapping.get('tactic', 'Unknown')}` (`{mitre_mapping.get('tactic_id', 'N/A')}`)",
        f"**Mapped Technique:** `{mitre_mapping.get('technique', 'Unknown')}` (`{mitre_mapping.get('technique_id', 'N/A')}`)",
    ]

    if related_technique:
        lines.append(f"**Related Technique:** `{related_technique}`")

    lines.extend(
        [
            "",
            f"**Analyst Rationale:** {mitre_mapping.get('rationale', 'No rationale available.')}",
            "",
            "**Simulated Intel Cache Signals**",
        ]
    )

    if matches:
        lines.extend(f"- {match}" for match in matches)
    else:
        lines.append("- No elevated protocol or service reputation hits were simulated for this alert.")

    return "\n".join(lines)


def run_validation() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample_alert = {
        "incident_id": "validation-threat-001",
        "security_disposition_tier": "Threat",
        "risk_score": 0.992,
        "service_type": "ftp",
        "flag": "REJ",
        "root_cause_indicators": [
            {"rank": 1, "feature": "diff_srv_rate", "impact": 0.1381},
            {"rank": 2, "feature": "dst_host_diff_srv_rate", "impact": 0.1124},
            {"rank": 3, "feature": "count", "impact": 0.0948},
        ],
        "traffic_context": {
            "service": "ftp",
            "flag": "REJ",
            "diff_srv_rate": 0.91,
            "dst_host_diff_srv_rate": 0.88,
            "count": 187,
            "srv_count": 121,
            "serror_rate": 0.74,
            "num_failed_logins": 2,
            "logged_in": 0,
            "is_guest_login": 1,
            "root_shell": 0,
            "su_attempted": 0,
        },
    }

    enrichment = enrich_incident(sample_alert)
    print(render_threat_intel_markdown(enrichment))


if __name__ == "__main__":
    run_validation()
