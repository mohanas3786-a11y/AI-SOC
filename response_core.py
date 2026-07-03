from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any


INCIDENT_TICKETS_DIR = Path("incident_tickets")
CRITICAL_BANNER = "[CRITICAL ACTION: CONTAINMENT DEPLOYED IMMEDIATELY]"
RESPONSE_SECTION_TITLE = "### \U0001F6E1\uFE0F Autonomous Response Actions & Playbooks"
MARKDOWN_ENCODING = "utf-8-sig"

SERVICE_PORT_MAP = {
    "http": 80,
    "http_443": 443,
    "https": 443,
    "domain": 53,
    "ftp": 21,
    "ftp_data": 20,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "imap4": 143,
    "pop_3": 110,
    "private": 0,
}


@dataclass
class EnrichedTicketRecord:
    incident_id: str
    path: Path
    raw_markdown: str
    severity: str
    tactic: str
    tactic_id: str
    technique: str
    technique_id: str
    disposition: str
    service_type: str
    flag: str


@dataclass
class MitigationResult:
    playbook_name: str
    artifact_path: Path
    summary: str
    action_lines: list[str]


def _extract_first(pattern: str, content: str, default: str = "Unknown") -> str:
    match = re.search(pattern, content, flags=re.MULTILINE)
    return match.group(1).strip() if match else default


def load_ticket_record(ticket_path: Path) -> EnrichedTicketRecord:
    content = ticket_path.read_text(encoding=MARKDOWN_ENCODING)
    incident_id = _extract_first(r"^# Incident ([^\r\n]+)", content, ticket_path.stem)
    severity = _extract_first(r"\*\*Threat Intel Severity:\*\* `([^`]+)`", content)
    tactic = _extract_first(r"\*\*Mapped Tactic:\*\* `([^`]+)`", content)
    tactic_id = _extract_first(r"\*\*Mapped Tactic:\*\* `[^`]+` \(`([^`]+)`\)", content)
    technique = _extract_first(r"\*\*Mapped Technique:\*\* `([^`]+)`", content)
    technique_id = _extract_first(r"\*\*Mapped Technique:\*\* `[^`]+` \(`([^`]+)`\)", content)
    disposition = _extract_first(r"\*\*Disposition:\*\* `([^`]+)`", content)
    service_type = _extract_first(r"^\| Service Type \| `([^`]+)` \|$", content, "unknown")
    flag = _extract_first(r"^\| Flag \| `([^`]+)` \|$", content, "unknown")

    return EnrichedTicketRecord(
        incident_id=incident_id,
        path=ticket_path,
        raw_markdown=content,
        severity=severity,
        tactic=tactic,
        tactic_id=tactic_id,
        technique=technique,
        technique_id=technique_id,
        disposition=disposition,
        service_type=service_type,
        flag=flag,
    )


def discover_incident_ticket_paths(tickets_directory: Path) -> list[Path]:
    incident_paths: list[Path] = []
    for ticket_path in sorted(tickets_directory.glob("*.md")):
        content = ticket_path.read_text(encoding=MARKDOWN_ENCODING)
        if content.lstrip().startswith(CRITICAL_BANNER):
            stripped = content.lstrip()[len(CRITICAL_BANNER):].lstrip()
            if stripped.startswith("# Incident "):
                incident_paths.append(ticket_path)
            continue
        if content.lstrip().startswith("# Incident "):
            incident_paths.append(ticket_path)
    return incident_paths


class AutonomousResponseEngine:
    def __init__(self, tickets_directory: Path = INCIDENT_TICKETS_DIR) -> None:
        self.tickets_directory = tickets_directory

    def orchestrate_mitigation(self, enriched_ticket: EnrichedTicketRecord) -> MitigationResult:
        if enriched_ticket.tactic_id == "TA0040":
            return self._playbook_dos(enriched_ticket)
        if enriched_ticket.tactic_id == "TA0007":
            return self._playbook_recon(enriched_ticket)
        if enriched_ticket.tactic_id in {"TA0001", "TA0004"}:
            return self._playbook_access(enriched_ticket)
        return self._playbook_generic(enriched_ticket)

    def _playbook_dos(self, ticket: EnrichedTicketRecord) -> MitigationResult:
        target_port = SERVICE_PORT_MAP.get(ticket.service_type.lower(), 0)
        artifact_path = self.tickets_directory / f"mitigate_{ticket.incident_id}.sh"
        script = "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -euo pipefail",
                "",
                f"# Incident {ticket.incident_id}",
                "# Populate SOURCE_IP from live sensor or edge telemetry before execution.",
                'SOURCE_IP="${SOURCE_IP:-<SOURCE_IP_FROM_SENSOR>}"',
                f'TARGET_PORT="${{TARGET_PORT:-{target_port}}}"',
                "",
                'if [[ "$SOURCE_IP" == "<SOURCE_IP_FROM_SENSOR>" ]]; then',
                '  echo "SOURCE_IP placeholder still set. Update with the hostile source IP before execution." >&2',
                "  exit 1",
                "fi",
                "",
                'iptables -I INPUT -s "$SOURCE_IP" -j DROP',
                'if [[ "$TARGET_PORT" -gt 0 ]]; then',
                '  iptables -I INPUT -s "$SOURCE_IP" -p tcp --dport "$TARGET_PORT" -j DROP',
                '  iptables -I INPUT -s "$SOURCE_IP" -p udp --dport "$TARGET_PORT" -j DROP',
                "fi",
            ]
        )
        artifact_path.write_text(script + "\n", encoding="utf-8")
        return MitigationResult(
            playbook_name="Playbook A - Denial of Service Containment",
            artifact_path=artifact_path,
            summary="Generated an `iptables` containment script to drop hostile traffic once the live source IP is injected.",
            action_lines=[
                f"- Routed to DoS containment because MITRE tactic `{ticket.tactic}` (`{ticket.tactic_id}`) maps to `{ticket.technique}`.",
                f"- Generated Linux mitigation script: `{artifact_path.name}`",
                f"- Target service observed in ticket: `{ticket.service_type}` on inferred port `{target_port}`",
                "- Execution guardrails require an operator or sensor bridge to populate `SOURCE_IP` before enforcement.",
            ],
        )

    def _playbook_recon(self, ticket: EnrichedTicketRecord) -> MitigationResult:
        artifact_path = self.tickets_directory / f"quarantine_{ticket.incident_id}.rules"
        rule = "\n".join(
            [
                f"# Incident {ticket.incident_id}",
                "# Temporary reconnaissance quarantine rule. Replace $EXTERNAL_NET source host at deployment time.",
                (
                    f'alert ip $EXTERNAL_NET any -> $HOME_NET any '
                    f'(msg:"AI-SOC temporary quarantine for scanner {ticket.incident_id}"; '
                    f'flow:stateless; flags:0; classtype:attempted-recon; sid:{self._sid_from_incident(ticket.incident_id)}; rev:1;)'
                ),
            ]
        )
        artifact_path.write_text(rule + "\n", encoding="utf-8")
        return MitigationResult(
            playbook_name="Playbook B - Discovery and Scanning Quarantine",
            artifact_path=artifact_path,
            summary="Generated a temporary Suricata/Snort rule snippet to quarantine suspected reconnaissance traffic at the edge.",
            action_lines=[
                f"- Routed to reconnaissance playbook because MITRE tactic `{ticket.tactic}` (`{ticket.tactic_id}`) indicates scanning behavior.",
                f"- Generated IDS quarantine snippet: `{artifact_path.name}`",
                f"- Service/flag context used for analyst verification: `{ticket.service_type}` / `{ticket.flag}`",
                "- Deploy the rule to the edge sensor and substitute the hostile scanner IP from live telemetry.",
            ],
        )

    def _playbook_access(self, ticket: EnrichedTicketRecord) -> MitigationResult:
        artifact_path = self.tickets_directory / f"access_response_{ticket.incident_id}.txt"
        instructions = "\n".join(
            [
                f"Incident {ticket.incident_id}",
                f"Tactic: {ticket.tactic} ({ticket.tactic_id})",
                f"Technique: {ticket.technique} ({ticket.technique_id})",
                "",
                "Mock orchestration steps:",
                "1. Revoke active session tokens for the affected principal in the identity provider.",
                "2. Trigger immediate password reset and step-up MFA enrollment.",
                "3. Invalidate cached API tokens for the impacted application scope.",
                "4. Notify IAM and SecOps queues for follow-up identity compromise review.",
            ]
        )
        artifact_path.write_text(instructions + "\n", encoding="utf-8")
        return MitigationResult(
            playbook_name="Playbook C - Unauthorized Access and Privilege Escalation",
            artifact_path=artifact_path,
            summary="Generated a mock orchestration plan to revoke tokens and force password reset flow for suspected account compromise.",
            action_lines=[
                f"- Routed to identity containment because MITRE tactic `{ticket.tactic}` (`{ticket.tactic_id}`) reflects access abuse or escalation.",
                f"- Generated orchestration instruction file: `{artifact_path.name}`",
                "- Recommended machine-speed actions: revoke active sessions, rotate credentials, and enforce MFA step-up.",
            ],
        )

    def _playbook_generic(self, ticket: EnrichedTicketRecord) -> MitigationResult:
        artifact_path = self.tickets_directory / f"manual_review_{ticket.incident_id}.md"
        note = "\n".join(
            [
                f"# Manual Review Required for Incident {ticket.incident_id}",
                "",
                f"- Tactic: `{ticket.tactic}` (`{ticket.tactic_id}`)",
                f"- Technique: `{ticket.technique}` (`{ticket.technique_id}`)",
                "",
                "Automated containment could not safely map this alert to a deterministic playbook.",
                "Escalate to a human responder for validation and selective enforcement.",
            ]
        )
        artifact_path.write_text(note + "\n", encoding="utf-8")
        return MitigationResult(
            playbook_name="Fallback Playbook - Human Escalation",
            artifact_path=artifact_path,
            summary="Generated a manual review brief because the alert did not match a supported autonomous containment family.",
            action_lines=[
                f"- No deterministic playbook matched MITRE tactic `{ticket.tactic}` (`{ticket.tactic_id}`).",
                f"- Generated analyst handoff note: `{artifact_path.name}`",
            ],
        )

    @staticmethod
    def _sid_from_incident(incident_id: str) -> int:
        digits = "".join(character for character in incident_id if character.isdigit())
        seed = int(digits[:7]) if digits else 1000001
        return 9_000_000 + (seed % 999_999)


def render_response_markdown(result: MitigationResult) -> str:
    lines = [
        RESPONSE_SECTION_TITLE,
        "",
        f"**Selected Playbook:** `{result.playbook_name}`",
        f"**Response Artifact:** `{result.artifact_path.name}`",
        f"**Execution Summary:** {result.summary}",
        "",
        "**Response Actions**",
        *result.action_lines,
    ]
    return "\n".join(lines)


def apply_response_to_ticket(ticket: EnrichedTicketRecord, result: MitigationResult) -> None:
    content = ticket.raw_markdown
    if ticket.severity == "Critical" and not content.startswith(CRITICAL_BANNER):
        content = f"{CRITICAL_BANNER}\n\n{content}"

    response_block = render_response_markdown(result)
    section_pattern = rf"\n{re.escape(RESPONSE_SECTION_TITLE)}[\s\S]*$"
    if re.search(section_pattern, content):
        content = re.sub(section_pattern, "\n" + response_block, content)
    else:
        content = content.rstrip() + "\n\n" + response_block + "\n"

    ticket.path.write_text(content, encoding=MARKDOWN_ENCODING)


def run_validation() -> None:
    engine = AutonomousResponseEngine()
    ticket_paths = discover_incident_ticket_paths(engine.tickets_directory)

    if not ticket_paths:
        print("No incident tickets found in `incident_tickets/`. Run `incident_manager.py` first.")
        return

    print("## Autonomous Response Validation")
    print()
    processed = 0
    for ticket_path in ticket_paths:
        ticket = load_ticket_record(ticket_path)
        result = engine.orchestrate_mitigation(ticket)
        apply_response_to_ticket(ticket, result)
        processed += 1
        print(
            f"- Incident `{ticket.incident_id}` -> `{result.playbook_name}` "
            f"-> artifact `{result.artifact_path.name}`"
        )

    print()
    print(f"Processed tickets: `{processed}`")
    print(f"Updated directory: `{engine.tickets_directory.resolve()}`")


if __name__ == "__main__":
    run_validation()
