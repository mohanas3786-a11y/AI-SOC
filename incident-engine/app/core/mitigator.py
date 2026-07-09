from __future__ import annotations

import ipaddress
import logging
import os
import re
import threading
import time
from pathlib import Path

from app.database import SessionLocal
from app.models import PlaybookArtifact
from app.schemas import MitigationRequest, MitigationResponse

logger = logging.getLogger(__name__)

_MITIGATION_WINDOW_SECONDS = 300


class _MitigationRegistry:
    """Thread-safe in-memory registry tracking active containment deployments.

    Entries expire after ``_MITIGATION_WINDOW_SECONDS`` of inactivity,
    preventing unbounded memory growth under sustained attack volume.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, float] = {}

    def is_active(self, composite_key: str, now: float | None = None) -> bool:
        """Return ``True`` if *composite_key* was registered within the window."""
        now = now or time.monotonic()
        with self._lock:
            deadline = now - _MITIGATION_WINDOW_SECONDS
            ts = self._store.get(composite_key)
            if ts is None:
                return False
            if ts < deadline:
                del self._store[composite_key]
                return False
            return True

    def register(self, composite_key: str, now: float | None = None) -> None:
        """Record or refresh *composite_key* with the current timestamp."""
        now = now or time.monotonic()
        with self._lock:
            self._store[composite_key] = now

    def try_acquire(self, composite_key: str, now: float | None = None) -> bool:
        """Atomically check and reserve *composite_key* if not already active.

        Returns ``True`` if this caller acquired the slot (key was not
        registered or was expired).  Returns ``False`` if the key is still
        within the active window — the caller should skip generation.
        """
        now = now or time.monotonic()
        deadline = now - _MITIGATION_WINDOW_SECONDS
        with self._lock:
            ts = self._store.get(composite_key)
            if ts is not None and ts >= deadline:
                return False
            self._store[composite_key] = now
            return True

    def evict_expired(self) -> int:
        """Purge stale entries and return the count removed."""
        now = time.monotonic()
        deadline = now - _MITIGATION_WINDOW_SECONDS
        with self._lock:
            expired = [k for k, ts in self._store.items() if ts < deadline]
            for k in expired:
                del self._store[k]
        return len(expired)


_registry = _MitigationRegistry()

_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output_artifacts"

ALERT_TYPE_TO_MITRE: dict[str, dict[str, str]] = {
    "network_scan": {"tactic": "TA0007", "technique": "T1046", "name": "Discovery / Network Service Scanning"},
    "dos": {"tactic": "TA0040", "technique": "T1498", "name": "Impact / Network Denial of Service"},
    "ddos": {"tactic": "TA0040", "technique": "T1498", "name": "Impact / Network Denial of Service"},
    "brute_force": {"tactic": "TA0001", "technique": "T1110", "name": "Initial Access / Brute Force"},
    "privilege_escalation": {"tactic": "TA0004", "technique": "T1068", "name": "Privilege Escalation / Exploitation for Privilege Escalation"},
}

FALLBACK_MITRE: dict[str, str] = {
    "tactic": "TA0011", "technique": "T1071", "name": "Command and Control / Application Layer Protocol",
}


def validate_and_standardize_ip(ip_str: str) -> str:
    if not ip_str:
        raise ValueError("IP address string cannot be empty.")

    clean_ip = ip_str.strip()

    try:
        validated_obj = ipaddress.ip_address(clean_ip)
        return str(validated_obj)
    except ValueError:
        logger.error("Security Alert: Malicious or invalid IP format detected: '%s'", ip_str)
        raise


def sanitize_alphanumeric_identifier(input_str: str, maximum_length: int = 64) -> str:
    if not input_str:
        return "UNKNOWN"

    truncated = str(input_str)[:maximum_length]

    sanitized = re.sub(r"[^a-zA-Z0-9_\-]", "", truncated)

    if sanitized != truncated:
        logger.warning(
            "Input Sanitizer: Stripped unsafe characters from input string. "
            "Original: '%s' -> Sanitized: '%s'",
            truncated, sanitized,
        )

    return sanitized


def trigger_containment_playbook(
    action: str,
    target_ip: str,
    ticket_id: str,
    alert_type: str,
    output_dir: str | None = None,
) -> list[str]:
    actions_executed: list[str] = []
    output_path = Path(output_dir) if output_dir else _OUTPUT_DIR

    try:
        output_path.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        logger.exception("Failed to initialize the output artifacts directory framework.")
        return [f"error:directory_creation_failed:{e}"]

    try:
        safe_ip = validate_and_standardize_ip(target_ip)
        safe_ticket_id = sanitize_alphanumeric_identifier(ticket_id)
        safe_alert_type = sanitize_alphanumeric_identifier(alert_type)
        safe_action = sanitize_alphanumeric_identifier(action)
    except ValueError as val_err:
        logger.error(
            "Playbook Execution Aborted: Input validation layer blocked execution thread. Detail: %s",
            val_err,
        )
        return [f"error:input_validation_blocked:{val_err}"]
    except Exception as e:
        logger.exception("Unexpected exception caught during input sanitization execution.")
        return [f"error:internal_sanitization_failure:{e}"]

    mitre_meta = ALERT_TYPE_TO_MITRE.get(
        safe_alert_type.lower(),
        FALLBACK_MITRE,
    )
    tactic = mitre_meta["tactic"]

    logger.info(
        "Processing containment playbook request for Ticket: %s | Target: %s | Tactic: %s",
        safe_ticket_id, safe_ip, tactic,
    )

    composite_key = f"{safe_ip}:{tactic}"
    if not _registry.try_acquire(composite_key):
        logger.info(
            "Mitigation already active for target host. Skipping duplication. "
            "key=%s ticket=%s",
            composite_key, safe_ticket_id,
        )
        return [f"skipped:already_active:{composite_key}"]

    try:
        if tactic == "TA0040":
            playbook_file = output_path / f"mitigate_{safe_ticket_id}.sh"

            shell_content = (
                "#!/usr/bin/env bash\n"
                "# Automated Mitigation Playbook for DoS / High Rate Volumetric Attack\n"
                f"# Generated dynamically for Ticket ID: {safe_ticket_id}\n"
                "\n"
                f"echo 'Deploying localized firewall drops against hostile node: {safe_ip}'\n"
                f"sudo iptables -A INPUT -s {safe_ip} -j DROP\n"
                f"sudo iptables -A INPUT -s {safe_ip} -m limit --limit 3/min -j LOG "
                f"--log-prefix 'AI_SOC_DROP_DOS: '\n"
                "echo 'Containment layer successfully injected.'\n"
            )

            playbook_file.write_text(shell_content, encoding="utf-8")

            try:
                os.chmod(playbook_file, 0o750)
            except AttributeError:
                pass

            actions_executed.append(
                f"iptables_block_script:output_artifacts/mitigate_{safe_ticket_id}.sh",
            )
            logger.info(
                "Successfully generated executable bash firewall playbook for ticket %s",
                safe_ticket_id,
            )

        elif tactic == "TA0007":
            playbook_file = output_path / f"quarantine_{safe_ticket_id}.rules"

            sid_seed = sum(ord(c) for c in safe_ticket_id) + 2000000

            rule_content = (
                "# Automated Intrusion Detection Rule for Network Reconnaissance\n"
                f"# Generated dynamically for Ticket ID: {safe_ticket_id}\n"
                f"drop ip {safe_ip} any -> $HOME_NET any "
                f'(msg:"AI-SOC Active Recon Quarantine Block"; sid:{sid_seed}; rev:1;)\n'
            )

            playbook_file.write_text(rule_content, encoding="utf-8")

            actions_executed.append(
                f"suricata_rules:output_artifacts/quarantine_{safe_ticket_id}.rules",
            )
            logger.info(
                "Successfully compiled live signature network rules for ticket %s",
                safe_ticket_id,
            )

        elif tactic in ("TA0001", "TA0004"):
            playbook_file = output_path / f"access_response_{safe_ticket_id}.txt"

            orchestration_instructions = (
                "=== AUTONOMOUS IDENTITY & ACCESS MANAGEMENT ORCHESTRATION INTERFACE ===\n"
                f"TIMESTAMP EVENT: Dynamic Generation Workflow\n"
                f"SECURITY INCIDENT ID: {safe_ticket_id}\n"
                f"COMPROMISED ORIGIN HOST IP: {safe_ip}\n"
                "THREAT VECTOR CATEGORY: Authorization Bypass / Credential Abuse\n"
                "\n"
                "MANDATORY MITIGATION INSTRUCTIONS INJECTED TO ARCHITECTURE ROUTER:\n"
                f"1. Revoke all live OAuth2 and session tokens associated with origin connections from {safe_ip}.\n"
                "2. Enforce an immediate programmatic password reset flag across active user directories.\n"
                "3. Flag the specific host interface identifier for mandatory multi-factor re-authentication.\n"
            )

            playbook_file.write_text(orchestration_instructions, encoding="utf-8")

            actions_executed.append(
                f"iam_revocation_workflow:output_artifacts/access_response_{safe_ticket_id}.txt",
            )
            logger.info(
                "Successfully exported IAM orchestration playbook context for ticket %s",
                safe_ticket_id,
            )

        else:
            playbook_file = output_path / f"manual_review_{safe_ticket_id}.md"

            review_content = (
                f"# Security Alert: Manual Review Required for Ticket {safe_ticket_id}\n"
                f"The automation suite matched a fallback classification target for traffic "
                f"from `{safe_ip}`.\n"
                f"Requested Action: `{safe_action}` | "
                f"Alert Type Context: `{safe_alert_type}`.\n"
            )

            playbook_file.write_text(review_content, encoding="utf-8")

            actions_executed.append(
                f"manual_triage_file:output_artifacts/manual_review_{safe_ticket_id}.md",
            )
            logger.warning(
                "Unrecognized threat tactic profile encountered. "
                "Dispatched to manual markdown report tracking.",
            )
            _registry.register(composite_key)

    except Exception as run_err:
        logger.exception(
            "Critical engineering failure during playbook compilation for ticket %s",
            safe_ticket_id,
        )
        actions_executed.append(f"error:playbook_compilation_failed:{run_err}")

    try:
        db = SessionLocal()
        for action_entry in actions_executed:
            if action_entry.startswith("error:") or action_entry.startswith("skipped:"):
                continue
            parts = action_entry.split(":", 1)
            if len(parts) != 2:
                continue
            playbook_type = parts[0]
            file_path = parts[1]
            file_name = file_path.split("/")[-1]
            file_type = file_name.rsplit(".", 1)[-1] if "." in file_name else "txt"

            artifact = PlaybookArtifact(
                ticket_id=safe_ticket_id,
                file_name=file_name,
                file_type=file_type,
                playbook_type=playbook_type,
            )
            db.add(artifact)
        db.commit()
        logger.info("Playbook artifacts for ticket %s persisted to database", safe_ticket_id)
    except Exception:
        logger.exception("Failed to persist playbook artifacts for ticket %s", safe_ticket_id)
    finally:
        db.close()

    return actions_executed


def execute_mitigation(payload: MitigationRequest) -> MitigationResponse:
    actions = trigger_containment_playbook(
        action=payload.action,
        target_ip=payload.target_ip,
        ticket_id=payload.ticket_id,
        alert_type=payload.alert_type,
    )

    status = "completed" if not any(a.startswith("error:") for a in actions) else "failed"

    return MitigationResponse(
        ticket_id=payload.ticket_id,
        status=status,
        actions_executed=actions,
    )
