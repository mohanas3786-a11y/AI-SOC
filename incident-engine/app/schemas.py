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
