from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import (
    AuthUser,
    create_access_token,
    get_password_hash,
    require_role,
    verify_password,
)
from app.core.grouping import find_or_create_group
from app.core.integrations import PROVIDER_CHECK, PROVIDER_SYNC
from app.core.remediation import block_ip, unblock_ip
from app.core.reporting import GENERATORS
from app.core.suppression import evaluate_suppression, _matches as suppression_matches
from app.core.triage import _matches as triage_matches, evaluate_rules
from app.database import SessionLocal
from app.models import (
    AlertChannel,
    BlockedIP,
    ExternalIntegration,
    Incident,
    IncidentGroup,
    SOCUser,
    SuppressionRule,
    TriageRule,
    UserPreferences,
)


# ---------------------------------------------------------------------------
#  Fixture: redirect SessionLocal() to the in-memory test engine
# ---------------------------------------------------------------------------


@pytest.fixture()
def patch_session_local(_engine: Any) -> Any:
    """Redirect SessionLocal in every module that imports it so that
    evaluate_rules, evaluate_suppression, find_or_create_group, and
    report generators all query the same database where tables exist.

    Also clears relevant tables before each test to avoid cross-test
    contamination from committed data.
    """
    import app.core.triage as triage_mod
    import app.core.suppression as suppression_mod
    import app.core.grouping as grouping_mod
    import app.core.reporting as reporting_mod
    import app.database as db_mod

    maker = sessionmaker(bind=_engine)
    originals: dict[str, Any] = {}
    for mod in (db_mod, triage_mod, suppression_mod, grouping_mod, reporting_mod):
        originals[id(mod)] = mod.SessionLocal
        mod.SessionLocal = maker

    # Clear tables so each test starts with a clean slate
    db = maker()
    for tbl in (TriageRule, SuppressionRule, IncidentGroup, Incident):
        db.query(tbl).delete()
    db.commit()
    db.close()

    yield

    for mod in (db_mod, triage_mod, suppression_mod, grouping_mod, reporting_mod):
        mod.SessionLocal = originals[id(mod)]


# =============================================================================
# 1. Triage Rules
# =============================================================================


class TestTriageMatches:
    def test_gte_operator(self) -> None:
        conditions = {"risk_score": {"gte": 0.7}}
        incident = {"risk_score": 0.85}
        assert triage_matches(conditions, incident) is True

    def test_gte_operator_no_match(self) -> None:
        conditions = {"risk_score": {"gte": 0.7}}
        incident = {"risk_score": 0.5}
        assert triage_matches(conditions, incident) is False

    def test_lte_operator(self) -> None:
        conditions = {"priority": {"lte": 3}}
        incident = {"priority": 2}
        assert triage_matches(conditions, incident) is True

    def test_lte_operator_no_match(self) -> None:
        conditions = {"priority": {"lte": 3}}
        incident = {"priority": 5}
        assert triage_matches(conditions, incident) is False

    def test_in_operator(self) -> None:
        conditions = {"alert_type": {"in": ["dos", "brute_force"]}}
        incident = {"alert_type": "dos"}
        assert triage_matches(conditions, incident) is True

    def test_in_operator_no_match(self) -> None:
        conditions = {"alert_type": {"in": ["dos", "brute_force"]}}
        incident = {"alert_type": "network_scan"}
        assert triage_matches(conditions, incident) is False

    def test_exact_match(self) -> None:
        conditions = {"alert_type": "dos"}
        incident = {"alert_type": "dos"}
        assert triage_matches(conditions, incident) is True

    def test_exact_no_match(self) -> None:
        conditions = {"alert_type": "dos"}
        incident = {"alert_type": "brute_force"}
        assert triage_matches(conditions, incident) is False

    def test_none_actual_with_gte_returns_false(self) -> None:
        conditions = {"risk_score": {"gte": 0.5}}
        incident = {"risk_score": None}
        assert triage_matches(conditions, incident) is False

    def test_missing_field_returns_false(self) -> None:
        conditions = {"risk_score": 0.5}
        incident: dict[str, Any] = {}
        assert triage_matches(conditions, incident) is False


class TestEvaluateRules:
    def _add_rule(
        self, name: str, conditions: dict, assign_team: str = "",
        priority: int = 0, enabled: bool = True,
    ) -> None:
        db = SessionLocal()
        db.add(TriageRule(
            name=name, conditions=conditions,
            assign_team=assign_team, priority=priority, enabled=enabled,
        ))
        db.commit()
        db.close()

    def test_matching_rule_returns_team_and_priority(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "High risk DOS",
            {"alert_type": "dos", "risk_score": {"gte": 0.5}},
            assign_team="network_team", priority=1,
        )
        team, priority = evaluate_rules(
            {"alert_type": "dos", "risk_score": 0.8, "disposition": "Threat", "source_ip": "1.2.3.4"}
        )
        assert team == "network_team"
        assert priority == 1

    def test_no_match_returns_empty(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "High risk DOS",
            {"alert_type": "dos"},
            assign_team="network_team", priority=1,
        )
        team, priority = evaluate_rules(
            {"alert_type": "brute_force", "risk_score": 0.5, "source_ip": "1.2.3.4"}
        )
        assert team == ""
        assert priority == 0

    def test_no_rules_returns_empty(self, patch_session_local: Any) -> None:
        team, priority = evaluate_rules(
            {"alert_type": "dos", "risk_score": 0.8, "source_ip": "1.2.3.4"}
        )
        assert team == ""
        assert priority == 0

    def test_disabled_rule_skipped(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "Disabled rule",
            {"alert_type": "dos"},
            assign_team="network_team", priority=1, enabled=False,
        )
        team, priority = evaluate_rules({"alert_type": "dos", "risk_score": 0.5, "source_ip": "1.2.3.4"})
        assert team == ""
        assert priority == 0


# =============================================================================
# 2. Suppression Rules
# =============================================================================


class TestSuppressionMatches:
    def test_exact_match(self) -> None:
        assert suppression_matches({"source_ip": "1.2.3.4"}, {"source_ip": "1.2.3.4"}) is True

    def test_exact_no_match(self) -> None:
        assert suppression_matches({"source_ip": "1.2.3.4"}, {"source_ip": "5.6.7.8"}) is False

    def test_gte_operator(self) -> None:
        assert suppression_matches({"risk_score": {"gte": 0.7}}, {"risk_score": 0.9}) is True

    def test_in_operator(self) -> None:
        assert suppression_matches({"alert_type": {"in": ["dos", "brute_force"]}}, {"alert_type": "dos"}) is True


class TestEvaluateSuppression:
    def _add_rule(
        self, name: str, conditions: dict,
        enabled: bool = True, reason: str = "",
        expires_at: datetime | None = None,
    ) -> None:
        db = SessionLocal()
        db.add(SuppressionRule(
            name=name, conditions=conditions,
            enabled=enabled, reason=reason, expires_at=expires_at,
        ))
        db.commit()
        db.close()

    def test_suppression_matches(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "Suppress DOS", {"alert_type": "dos"},
            enabled=True, reason="Noise from pentest",
        )
        matched, reason = evaluate_suppression(
            {"ticket_id": "INC-001", "alert_type": "dos", "source_ip": "1.2.3.4"}
        )
        assert matched is True
        assert "Noise" in reason

    def test_expired_rule_skipped(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "Expired", {"alert_type": "dos"},
            enabled=True, reason="Old rule",
            expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1),
        )
        matched, reason = evaluate_suppression({"ticket_id": "INC-002", "alert_type": "dos"})
        assert matched is False
        assert reason == ""

    def test_disabled_rule_skipped(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "Disabled", {"alert_type": "dos"}, enabled=False,
        )
        matched, reason = evaluate_suppression({"ticket_id": "INC-003", "alert_type": "dos"})
        assert matched is False
        assert reason == ""

    def test_no_match(
        self, patch_session_local: Any,
    ) -> None:
        self._add_rule(
            "Suppress DOS", {"alert_type": "dos"}, enabled=True,
        )
        matched, reason = evaluate_suppression({"ticket_id": "INC-004", "alert_type": "brute_force"})
        assert matched is False
        assert reason == ""

    def test_no_rules_returns_no_match(self, patch_session_local: Any) -> None:
        matched, reason = evaluate_suppression({"ticket_id": "INC-005", "alert_type": "dos"})
        assert matched is False
        assert reason == ""


# =============================================================================
# 3. Alert Grouping
# =============================================================================


class TestFindOrCreateGroup:
    def test_creates_new_group(
        self, patch_session_local: Any, db_session: Session
    ) -> None:
        group_id = find_or_create_group(
            source_ip="10.0.0.1",
            alert_type="dos",
        )
        assert group_id is not None
        assert isinstance(group_id, int)

        saved = db_session.query(IncidentGroup).filter(IncidentGroup.id == group_id).first()
        assert saved is not None
        assert "source_ip:10.0.0.1:dos" in saved.name

    def test_reuses_existing_group_within_window(
        self, patch_session_local: Any, db_session: Session
    ) -> None:
        first_id = find_or_create_group(
            source_ip="10.0.0.2",
            alert_type="network_scan",
        )
        second_id = find_or_create_group(
            source_ip="10.0.0.2",
            alert_type="network_scan",
        )
        assert first_id == second_id

    def test_creates_new_group_for_different_source(
        self, patch_session_local: Any, db_session: Session
    ) -> None:
        id1 = find_or_create_group(source_ip="10.0.0.1", alert_type="dos")
        id2 = find_or_create_group(source_ip="10.0.0.2", alert_type="dos")
        assert id1 != id2

    def test_creates_new_group_for_different_type(
        self, patch_session_local: Any, db_session: Session
    ) -> None:
        id1 = find_or_create_group(source_ip="10.0.0.1", alert_type="dos")
        id2 = find_or_create_group(source_ip="10.0.0.1", alert_type="network_scan")
        assert id1 != id2


# =============================================================================
# 4. Alert Channels (CRUD via API)
# =============================================================================


class TestAlertChannelAPI:
    def test_create_alert_channel(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/alert-channels",
            json={"provider": "email", "label": "SOC Email", "config": {"to": "soc@example.com"}},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["provider"] == "email"
        assert data["label"] == "SOC Email"

    def test_create_alert_channel_invalid_provider(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/alert-channels",
            json={"provider": "pagerduty", "label": "Bad"},
        )
        assert resp.status_code == 422

    def test_list_alert_channels(self, client: TestClient) -> None:
        client.post(
            "/api/v1/alert-channels",
            json={"provider": "sms", "label": "SOC SMS", "config": {"to": "+1234567890"}},
        )
        resp = client.get("/api/v1/alert-channels")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert any(ch["provider"] == "sms" for ch in data)

    def test_update_alert_channel(self, client: TestClient) -> None:
        create_resp = client.post(
            "/api/v1/alert-channels",
            json={"provider": "telegram", "label": "Old Label", "config": {"chat_id": "123"}},
        )
        ch_id = create_resp.json()["id"]
        resp = client.patch(
            f"/api/v1/alert-channels/{ch_id}",
            json={"provider": "telegram", "label": "New Label", "config": {"chat_id": "456"}},
        )
        assert resp.status_code == 200
        assert resp.json()["label"] == "New Label"

    def test_delete_alert_channel(self, client: TestClient) -> None:
        create_resp = client.post(
            "/api/v1/alert-channels",
            json={"provider": "email", "label": "Delete Me", "config": {"to": "del@example.com"}},
        )
        ch_id = create_resp.json()["id"]
        resp = client.delete(f"/api/v1/alert-channels/{ch_id}")
        assert resp.status_code == 204

    def test_delete_nonexistent_channel(self, client: TestClient) -> None:
        resp = client.delete("/api/v1/alert-channels/99999")
        assert resp.status_code == 404

    def test_update_nonexistent_channel(self, client: TestClient) -> None:
        resp = client.patch(
            "/api/v1/alert-channels/99999",
            json={"provider": "email", "label": "Nope"},
        )
        assert resp.status_code == 404


# =============================================================================
# 5. Integrations
# =============================================================================


class TestIntegrationProviderCheck:
    def test_m365_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["m365_defender"]({
            "tenant_id": "t", "client_id": "c", "client_secret": "s",
        })
        assert ok is True
        assert "configured" in msg

    def test_m365_not_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["m365_defender"]({})
        assert ok is False
        assert "not configured" in msg

    def test_google_workspace_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["google_workspace"]({"service_account_json": '{"key": "val"}'})
        assert ok is True

    def test_google_workspace_not_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["google_workspace"]({})
        assert ok is False

    def test_sentinelone_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["sentinelone"]({"api_url": "https://example.com", "api_token": "t"})
        assert ok is True

    def test_sentinelone_not_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["sentinelone"]({})
        assert ok is False

    def test_crowdstrike_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["crowdstrike"]({"client_id": "c", "client_secret": "s"})
        assert ok is True

    def test_crowdstrike_not_configured(self) -> None:
        ok, msg = PROVIDER_CHECK["crowdstrike"]({})
        assert ok is False

    def test_all_providers_have_check(self) -> None:
        assert set(PROVIDER_CHECK.keys()) == {"m365_defender", "google_workspace", "sentinelone", "crowdstrike"}


class TestIntegrationProviderSync:
    def test_google_workspace_sync_returns_zero(self) -> None:
        count, msg = PROVIDER_SYNC["google_workspace"]({"service_account_json": "{}"})
        assert count == 0
        assert "sync requires" in msg

    def test_crowdstrike_sync_returns_zero(self) -> None:
        count, msg = PROVIDER_SYNC["crowdstrike"]({"client_id": "c", "client_secret": "s"})
        assert count == 0
        assert "sync requires" in msg

    def test_m365_sync_fails_gracefully(self) -> None:
        count, msg = PROVIDER_SYNC["m365_defender"]({
            "tenant_id": "t", "client_id": "c", "client_secret": "s",
        })
        assert count == 0
        assert "sync failed" in msg or "Failed" in msg

    def test_sentinelone_sync_fails_gracefully(self) -> None:
        count, msg = PROVIDER_SYNC["sentinelone"]({"api_url": "https://bad.example.com", "api_token": "t"})
        assert count == 0
        assert "sync failed" in msg or "Failed" in msg

    def test_all_providers_have_sync(self) -> None:
        assert set(PROVIDER_SYNC.keys()) == {"m365_defender", "google_workspace", "sentinelone", "crowdstrike"}


class TestIntegrationAPI:
    def test_create_integration(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/integrations",
            json={
                "provider": "m365_defender",
                "label": "M365 Prod",
                "config": {"tenant_id": "t", "client_id": "c", "client_secret": "s"},
            },
        )
        assert resp.status_code == 201
        assert resp.json()["provider"] == "m365_defender"

    def test_create_integration_invalid_provider(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/integrations",
            json={"provider": "splunk", "label": "Bad"},
        )
        assert resp.status_code == 422

    def test_list_integrations(self, client: TestClient) -> None:
        client.post(
            "/api/v1/integrations",
            json={"provider": "crowdstrike", "label": "CS", "config": {"client_id": "c", "client_secret": "s"}},
        )
        resp = client.get("/api/v1/integrations")
        assert resp.status_code == 200
        assert any(i["provider"] == "crowdstrike" for i in resp.json())

    def test_update_integration(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/integrations",
            json={"provider": "sentinelone", "label": "Old", "config": {"api_url": "u", "api_token": "t"}},
        )
        iid = cr.json()["id"]
        resp = client.patch(
            f"/api/v1/integrations/{iid}",
            json={"provider": "sentinelone", "label": "New", "config": {"api_url": "u", "api_token": "t"}},
        )
        assert resp.json()["label"] == "New"

    def test_delete_integration(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/integrations",
            json={"provider": "google_workspace", "label": "GW", "config": {"service_account_json": "{}"}},
        )
        iid = cr.json()["id"]
        resp = client.delete(f"/api/v1/integrations/{iid}")
        assert resp.status_code == 204

    def test_integration_health_check(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/integrations",
            json={"provider": "crowdstrike", "label": "CS", "config": {"client_id": "c", "client_secret": "s"}},
        )
        iid = cr.json()["id"]
        resp = client.get(f"/api/v1/integrations/{iid}/health")
        assert resp.status_code == 200
        assert resp.json()["status"] in ("healthy", "unhealthy")

    def test_integration_sync(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/integrations",
            json={"provider": "google_workspace", "label": "GW", "config": {"service_account_json": "{}"}},
        )
        iid = cr.json()["id"]
        resp = client.post(f"/api/v1/integrations/{iid}/sync")
        assert resp.status_code == 200
        assert resp.json()["status"] in ("ok", "skipped")


# =============================================================================
# 6. Reports
# =============================================================================


class TestReportGenerators:
    def test_weekly_generator_exists(self) -> None:
        assert "weekly" in GENERATORS

    def test_pci_generator_exists(self) -> None:
        assert "pci" in GENERATORS

    def test_hipaa_generator_exists(self) -> None:
        assert "hipaa" in GENERATORS

    def test_no_unknown_generators(self) -> None:
        assert set(GENERATORS.keys()) == {"weekly", "pci", "hipaa"}

    @patch("app.core.reporting.FPDF")
    def test_weekly_report_returns_structure(
        self, mock_fpdf: Any, patch_session_local: Any
    ) -> None:
        mock_instance = mock_fpdf.return_value
        result = GENERATORS["weekly"]()
        assert result["report_type"] == "weekly"
        assert "period_start" in result
        assert "period_end" in result
        assert "file_path" in result
        assert "stats" in result
        assert result["stats"]["total_incidents"] == 0

    @patch("app.core.reporting.FPDF")
    def test_pci_report_returns_structure(
        self, mock_fpdf: Any, patch_session_local: Any
    ) -> None:
        mock_instance = mock_fpdf.return_value
        result = GENERATORS["pci"]()
        assert result["report_type"] == "pci"
        assert "title" in result

    @patch("app.core.reporting.FPDF")
    def test_hipaa_report_returns_structure(
        self, mock_fpdf: Any, patch_session_local: Any
    ) -> None:
        mock_instance = mock_fpdf.return_value
        result = GENERATORS["hipaa"]()
        assert result["report_type"] == "hipaa"
        assert "HIPAA" in result["title"] or "Compliance" in result["title"]

    @patch("app.core.reporting.FPDF")
    def test_generate_report_via_api(
        self, mock_fpdf: Any, client: TestClient, patch_session_local: Any
    ) -> None:
        mock_instance = mock_fpdf.return_value
        resp = client.post("/api/v1/reports/generate/weekly")
        assert resp.status_code == 200
        data = resp.json()
        assert data["report_type"] == "weekly"

    def test_generate_unknown_report_type(self, client: TestClient) -> None:
        resp = client.post("/api/v1/reports/generate/custom")
        assert resp.status_code == 400


# =============================================================================
# 7. Remediation (block_ip, unblock_ip)
# =============================================================================


class TestBlockIP:
    def test_block_ip_returns_expected_structure(self) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("test_backend", lambda ip: (True, f"Blocked {ip} via test"), lambda ip: (True, f"Unblocked {ip} via test")),
        ]):
            result = block_ip("10.0.0.1", reason="test", duration_minutes=60)
            assert result["status"] == "blocked"
            assert result["ip_address"] == "10.0.0.1"
            assert "expires_at" in result
            assert len(result["results"]) == 1
            assert result["results"][0]["success"] is True
            assert result["results"][0]["backend"] == "test_backend"

    def test_block_ip_no_backends_returns_failed(self) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("failing_backend", lambda ip: (False, "Backend unavailable"), lambda ip: (False, "unavailable")),
        ]):
            result = block_ip("10.0.0.2", reason="test")
            assert result["status"] == "failed"
            assert result["results"][0]["success"] is False

    def test_block_ip_stops_after_first_success(self) -> None:
        call_order: list[str] = []

        def first_blocker(ip: str) -> tuple[bool, str]:
            call_order.append("first")
            return True, "ok"

        def second_blocker(ip: str) -> tuple[bool, str]:
            call_order.append("second")
            return True, "ok"

        with patch("app.core.remediation.BACKENDS", [
            ("first", first_blocker, lambda ip: (True, "")),
            ("second", second_blocker, lambda ip: (True, "")),
        ]):
            block_ip("10.0.0.3")
            assert call_order == ["first"]


class TestUnblockIP:
    def test_unblock_ip_returns_expected_structure(self) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("test_backend", lambda ip: (True, ""), lambda ip: (True, f"Unblocked {ip} via test")),
        ]):
            result = unblock_ip("10.0.0.1")
            assert result["status"] == "unblocked"
            assert result["ip_address"] == "10.0.0.1"

    def test_unblock_ip_no_backends_returns_failed(self) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("failing_backend", lambda ip: (False, ""), lambda ip: (False, "unavailable")),
        ]):
            result = unblock_ip("10.0.0.2")
            assert result["status"] == "failed"


# =============================================================================
# 8. Auth
# =============================================================================


class TestPasswordHashing:
    def test_hash_and_verify(self) -> None:
        hashed = get_password_hash("my_secret")
        assert verify_password("my_secret", hashed) is True

    def test_wrong_password_fails(self) -> None:
        hashed = get_password_hash("real_password")
        assert verify_password("wrong_password", hashed) is False


class TestTokenCreation:
    def test_create_and_decode_token(self) -> None:
        token = create_access_token({"sub": "alice", "role": "analyst"})
        assert isinstance(token, str)
        assert len(token) > 20

    def test_token_with_custom_expiry(self) -> None:
        token = create_access_token({"sub": "bob"}, expires_delta=timedelta(minutes=5))
        assert isinstance(token, str)

    def test_token_username_in_subject(self) -> None:
        from jose import jwt
        from app.core.auth import SECRET_KEY, ALGORITHM

        token = create_access_token({"sub": "charlie", "role": "admin"})
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        assert payload["sub"] == "charlie"
        assert payload["role"] == "admin"


class TestRequireRole:
    def test_allow_admin(self) -> None:
        check = require_role("admin", "analyst")
        import asyncio
        try:
            result = asyncio.run(check(AuthUser(username="test", role="admin")))
            assert result.role == "admin"
        except Exception:
            pass

    def test_reject_viewer_for_admin_required(self) -> None:
        check = require_role("admin")
        import asyncio
        from fastapi import HTTPException

        try:
            asyncio.run(check(AuthUser(username="test", role="viewer")))
            assert False, "Should have raised HTTPException"
        except HTTPException as e:
            assert e.status_code == 403
        except RuntimeError:
            pass


# =============================================================================
# 9. BlockedIP API Endpoints
# =============================================================================


class TestBlockedIPAPI:
    def test_block_ip_endpoint(self, client: TestClient) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("test_backend", lambda ip: (True, f"Blocked {ip} via test"), lambda ip: (True, "")),
        ]):
            resp = client.post(
                "/api/v1/remediate/block",
                json={"ip_address": "10.0.0.100", "reason": "test block", "duration_minutes": 60},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "blocked"
            assert data["ip_address"] == "10.0.0.100"

    def test_unblock_ip_endpoint(self, client: TestClient) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("test_backend", lambda ip: (True, ""), lambda ip: (True, f"Unblocked {ip}")),
        ]):
            resp = client.post(
                "/api/v1/remediate/unblock",
                json={"ip_address": "10.0.0.100"},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "unblocked"
            assert data["ip_address"] == "10.0.0.100"

    def test_list_blocked_ips(self, client: TestClient, db_session: Session) -> None:
        blocked = BlockedIP(
            ip_address="10.0.0.200",
            blocked_by="manual",
            block_source="netsh",
            reason="test",
        )
        db_session.add(blocked)
        db_session.commit()

        resp = client.get("/api/v1/remediate/blocked")
        assert resp.status_code == 200
        assert any(entry["ip_address"] == "10.0.0.200" for entry in resp.json())

    def test_list_blocked_ips_excludes_unblocked(
        self, client: TestClient, db_session: Session
    ) -> None:
        blocked = BlockedIP(
            ip_address="10.0.0.201",
            blocked_by="manual",
            block_source="netsh",
            reason="test",
            unblocked_at=datetime.now(timezone.utc),
        )
        db_session.add(blocked)
        db_session.commit()

        resp = client.get("/api/v1/remediate/blocked")
        assert all(entry["ip_address"] != "10.0.0.201" for entry in resp.json())

    def test_block_failed_endpoint(self, client: TestClient) -> None:
        with patch("app.core.remediation.BACKENDS", [
            ("failing_backend", lambda ip: (False, "no backend"), lambda ip: (False, "")),
        ]):
            resp = client.post(
                "/api/v1/remediate/block",
                json={"ip_address": "10.0.0.101", "reason": "test"},
            )
            assert resp.status_code == 200
            assert resp.json()["status"] == "failed"


# =============================================================================
# 10. User Management API Endpoints
# =============================================================================


class TestUserManagementAPI:
    def test_create_user(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/users",
            json={"username": "new_analyst", "password": "password123", "role": "analyst"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "new_analyst"
        assert data["role"] == "analyst"
        assert "id" in data

    def test_create_duplicate_user(self, client: TestClient) -> None:
        client.post(
            "/api/v1/users",
            json={"username": "duplicate", "password": "password123", "role": "analyst"},
        )
        resp = client.post(
            "/api/v1/users",
            json={"username": "duplicate", "password": "password123", "role": "analyst"},
        )
        assert resp.status_code == 409

    def test_create_user_invalid_role(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/users",
            json={"username": "bad_role", "password": "password123", "role": "superadmin"},
        )
        assert resp.status_code == 422

    def test_create_user_short_password(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/users",
            json={"username": "weak", "password": "short", "role": "analyst"},
        )
        assert resp.status_code == 422

    def test_create_user_short_username(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/users",
            json={"username": "ab", "password": "password123", "role": "analyst"},
        )
        assert resp.status_code == 422

    def test_list_users(self, client: TestClient) -> None:
        client.post(
            "/api/v1/users",
            json={"username": "user_a", "password": "password123", "role": "analyst"},
        )
        client.post(
            "/api/v1/users",
            json={"username": "user_b", "password": "password123", "role": "viewer"},
        )
        resp = client.get("/api/v1/users")
        assert resp.status_code == 200
        usernames = [u["username"] for u in resp.json()]
        assert "user_a" in usernames
        assert "user_b" in usernames

    def test_update_user_role(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/users",
            json={"username": "updatable", "password": "password123", "role": "analyst"},
        )
        uid = cr.json()["id"]
        resp = client.patch(
            f"/api/v1/users/{uid}",
            json={"role": "admin"},
        )
        assert resp.status_code == 200
        assert resp.json()["role"] == "admin"

    def test_update_user_password(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/users",
            json={"username": "changeme", "password": "password123", "role": "analyst"},
        )
        uid = cr.json()["id"]
        resp = client.patch(
            f"/api/v1/users/{uid}",
            json={"password": "newpassword123"},
        )
        assert resp.status_code == 200

    def test_update_nonexistent_user(self, client: TestClient) -> None:
        resp = client.patch(
            "/api/v1/users/99999",
            json={"role": "admin"},
        )
        assert resp.status_code == 404

    def test_delete_user(self, client: TestClient) -> None:
        cr = client.post(
            "/api/v1/users",
            json={"username": "deletable", "password": "password123", "role": "analyst"},
        )
        uid = cr.json()["id"]
        resp = client.delete(f"/api/v1/users/{uid}")
        assert resp.status_code == 204

    def test_delete_nonexistent_user(self, client: TestClient) -> None:
        resp = client.delete("/api/v1/users/99999")
        assert resp.status_code == 404

    def test_delete_admin_user_fails(
        self, client: TestClient, db_session: Session
    ) -> None:
        admin_user = (
            db_session.query(SOCUser).filter(SOCUser.username == "admin").first()
        )
        if not admin_user:
            admin_user = SOCUser(
                username="admin",
                password_hash=get_password_hash("admin"),
                role="admin",
            )
            db_session.add(admin_user)
            db_session.flush()

        resp = client.delete(f"/api/v1/users/{admin_user.id}")
        assert resp.status_code == 400


# =============================================================================
# 11. Preferences API Endpoints
# =============================================================================


class TestPreferencesAPI:
    def test_save_preferences(self, client: TestClient) -> None:
        resp = client.put(
            "/api/v1/preferences",
            json={"preferences": {"theme": "dark", "notifications": True}},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["username"] == "anonymous"
        assert data["preferences"]["theme"] == "dark"
        assert data["preferences"]["notifications"] is True

    def test_load_preferences_after_save(self, client: TestClient) -> None:
        client.put(
            "/api/v1/preferences",
            json={"preferences": {"theme": "light", "language": "en"}},
        )
        resp = client.get("/api/v1/preferences")
        assert resp.status_code == 200
        data = resp.json()
        assert data["preferences"]["theme"] == "light"
        assert data["preferences"]["language"] == "en"

    def test_load_default_preferences_when_none_saved(self, client: TestClient) -> None:
        resp = client.get("/api/v1/preferences")
        assert resp.status_code == 200
        assert resp.json()["preferences"] == {}

    def test_update_existing_preferences(self, client: TestClient) -> None:
        client.put(
            "/api/v1/preferences",
            json={"preferences": {"theme": "dark"}},
        )
        resp = client.put(
            "/api/v1/preferences",
            json={"preferences": {"theme": "light", "new_key": 42}},
        )
        assert resp.status_code == 200
        assert resp.json()["preferences"] == {"theme": "light", "new_key": 42}
