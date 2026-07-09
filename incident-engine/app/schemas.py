from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IncidentRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "ticket_id": "INC-2026-0001",
                    "source_ip": "192.168.10.25",
                    "destination_ip": "10.0.5.14",
                    "alert_type": "network_scan",
                    "log_data": {
                        "protocol": "tcp",
                        "service": "http",
                        "flag": "REJ",
                        "count": 187,
                        "diff_srv_rate": 0.91,
                    },
                }
            ]
        },
    )

    ticket_id: str
    source_ip: str
    destination_ip: str
    alert_type: str
    log_data: dict[str, Any]


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    risk_score: float
    is_threat: bool
    top_contributing_factors: dict[str, float]
    recommended_action: str


class MitigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    action: str
    target_ip: str
    alert_type: str = "unknown"


class MitigationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    status: str
    actions_executed: list[str] = Field(default_factory=list)


class IncidentNoteCreate(BaseModel):
    content: str
    author: str = "analyst"


class IncidentNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: str
    content: str
    author: str
    created_at: datetime


class IncidentUpdate(BaseModel):
    status: str | None = None
    note: IncidentNoteCreate | None = None


class IncidentDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ticket_id: str
    source_ip: str
    destination_ip: str
    alert_type: str
    risk_score: float
    disposition: str
    status: str
    assigned_team: str = ""
    priority: int = 0
    enrichment_data: dict[str, Any] = {}
    top_contributing_factors: dict[str, Any]
    suppressed: bool = False
    suppression_reason: str = ""
    group_id: int | None = None
    timestamp: datetime | None
    notes: list[IncidentNoteResponse] = []


class WebhookCreate(BaseModel):
    url: str
    events: list[str] = ["threat"]
    label: str = ""

    @field_validator("url")
    @classmethod
    def _validate_url(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class WebhookResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    events: list[str]
    label: str
    created_at: datetime


class TriageRuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    conditions: dict[str, Any] = Field(default_factory=dict)
    assign_team: str = ""
    priority: int = 0
    enabled: bool = True


class TriageRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    conditions: dict[str, Any]
    assign_team: str
    priority: int
    enabled: bool
    created_at: datetime
    updated_at: datetime


class DashboardStats(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    total_incidents: int = 0
    by_disposition: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_team: dict[str, int] = {}
    recent_count: int = 0
    latest_timestamp: str | None = None


class IncidentReport(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ticket_id: str
    source_ip: str
    destination_ip: str
    alert_type: str
    risk_score: float
    disposition: str
    status: str
    assigned_team: str
    priority: int
    top_contributing_factors: dict[str, Any]
    enrichment_data: dict[str, Any]
    timestamp: str | None
    notes: list[IncidentNoteResponse] = []
    playbooks: list[dict[str, Any]] = []


class EnrichResponse(BaseModel):
    ticket_id: str
    enrichment: dict[str, Any]


class AlertChannelCreate(BaseModel):
    provider: str = Field(..., pattern=r"^(email|sms|telegram)$")
    label: str = ""
    config: dict[str, Any] = Field(default_factory=dict)
    events: list[str] = ["threat"]
    enabled: bool = True


class AlertChannelResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    provider: str
    label: str
    config: dict[str, Any]
    events: list[str]
    enabled: bool
    created_at: datetime
    updated_at: datetime


class SuppressionRuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    conditions: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    expires_at: str | None = None
    reason: str = ""


class SuppressionRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    conditions: dict[str, Any]
    enabled: bool
    expires_at: datetime | None = None
    reason: str
    created_at: datetime
    updated_at: datetime


class IncidentGroupResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    strategy: str
    time_window_minutes: int
    created_at: datetime
    incident_count: int = 0


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_type: str
    title: str
    period_start: datetime | None = None
    period_end: datetime | None = None
    file_path: str
    stats: dict[str, Any] = {}
    created_at: datetime


class ReportGenerateResponse(BaseModel):
    report_type: str
    title: str
    period_start: str
    period_end: str
    file_path: str
    stats: dict[str, Any]


class BlockIPRequest(BaseModel):
    ip_address: str
    reason: str = ""
    duration_minutes: int = 1440
    ticket_id: str | None = None


class BlockIPResponse(BaseModel):
    status: str
    ip_address: str
    block_source: str
    expires_at: str | None = None
    details: str = ""


class UnblockRequest(BaseModel):
    ip_address: str


class UnblockResponse(BaseModel):
    status: str
    ip_address: str
    details: str = ""


class IntegrationCreate(BaseModel):
    provider: str = Field(..., pattern=r"^(m365_defender|google_workspace|sentinelone|crowdstrike)$")
    label: str = ""
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class IntegrationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    provider: str
    label: str
    config: dict[str, Any]
    enabled: bool
    last_sync_at: datetime | None = None
    last_health: str = "unknown"
    created_at: datetime
    updated_at: datetime


class IntegrationSyncResponse(BaseModel):
    integration_id: int
    provider: str
    status: str
    alerts_fetched: int = 0
    message: str = ""


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="analyst", pattern=r"^(admin|analyst|viewer)$")


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    created_at: datetime
    updated_at: datetime


class UserUpdate(BaseModel):
    password: str | None = None
    role: str | None = None


class PreferencesUpdate(BaseModel):
    preferences: dict[str, Any]


class PreferencesResponse(BaseModel):
    username: str
    preferences: dict[str, Any]


class BlockedIPEntry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    blocked_by: str
    block_source: str
    ticket_id: str | None = None
    reason: str
    blocked_at: datetime
    expires_at: datetime | None = None
    unblocked_at: datetime | None = None


class RetrainResponse(BaseModel):
    status: str
    accuracy: float | None = None
    samples: int | None = None
    training_time_seconds: float | None = None
    feature_importance: dict[str, float] | None = None
    message: str = ""
