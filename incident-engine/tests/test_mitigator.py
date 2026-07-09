from __future__ import annotations

from pathlib import Path

import pytest

from app.core.mitigator import (
    _MitigationRegistry,
    sanitize_alphanumeric_identifier,
    trigger_containment_playbook,
    validate_and_standardize_ip,
)


class TestValidateAndStandardizeIP:
    def test_valid_ipv4(self) -> None:
        assert validate_and_standardize_ip(" 192.168.1.1 ") == "192.168.1.1"

    def test_valid_ipv6(self) -> None:
        assert validate_and_standardize_ip("::1") == "::1"

    def test_invalid_ip_raises(self) -> None:
        with pytest.raises(ValueError):
            validate_and_standardize_ip("not-an-ip")

    def test_empty_raises(self) -> None:
        with pytest.raises(ValueError):
            validate_and_standardize_ip("")


class TestSanitizeAlphanumericIdentifier:
    def test_keeps_safe_chars(self) -> None:
        assert sanitize_alphanumeric_identifier("INC-TEST-001") == "INC-TEST-001"

    def test_strips_unsafe_chars(self) -> None:
        assert sanitize_alphanumeric_identifier("hello world<script>") == "helloworldscript"

    def test_truncates_long(self) -> None:
        long_str = "a" * 100
        assert len(sanitize_alphanumeric_identifier(long_str, 32)) == 32

    def test_empty_returns_unknown(self) -> None:
        assert sanitize_alphanumeric_identifier("") == "UNKNOWN"


class TestMitigationRegistry:
    def test_try_acquire_returns_true_for_new_key(self) -> None:
        reg = _MitigationRegistry()
        assert reg.try_acquire("1.2.3.4:TA0007", now=1000.0) is True

    def test_try_acquire_returns_false_within_window(self) -> None:
        reg = _MitigationRegistry()
        assert reg.try_acquire("1.2.3.4:TA0007", now=1000.0) is True
        assert reg.try_acquire("1.2.3.4:TA0007", now=1100.0) is False

    def test_try_acquire_returns_true_after_expiry(self) -> None:
        reg = _MitigationRegistry()
        assert reg.try_acquire("1.2.3.4:TA0007", now=1000.0) is True
        assert reg.try_acquire("1.2.3.4:TA0007", now=2000.0) is True


class TestTriggerContainmentPlaybook:
    def test_generates_iptables_for_dos(self, tmp_path: Path) -> None:
        actions = trigger_containment_playbook(
            action="block_ip",
            target_ip="10.0.0.1",
            ticket_id="INC-001",
            alert_type="dos",
            output_dir=str(tmp_path),
        )
        assert any("iptables_block_script" in a for a in actions)

    def test_generates_suricata_for_scan(self, tmp_path: Path) -> None:
        actions = trigger_containment_playbook(
            action="block_ip",
            target_ip="10.0.0.2",
            ticket_id="INC-002",
            alert_type="network_scan",
            output_dir=str(tmp_path),
        )
        assert any("suricata_rules" in a for a in actions)

    def test_generates_iam_for_brute_force(self, tmp_path: Path) -> None:
        actions = trigger_containment_playbook(
            action="block_ip",
            target_ip="10.0.0.3",
            ticket_id="INC-003",
            alert_type="brute_force",
            output_dir=str(tmp_path),
        )
        assert any("iam_revocation_workflow" in a for a in actions)

    def test_rejects_invalid_ip(self, tmp_path: Path) -> None:
        actions = trigger_containment_playbook(
            action="block_ip",
            target_ip="not-an-ip",
            ticket_id="INC-004",
            alert_type="dos",
            output_dir=str(tmp_path),
        )
        assert any("error:input_validation_blocked" in a for a in actions)
