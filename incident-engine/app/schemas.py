from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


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


class MitigationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    status: str
    actions_executed: list[str] = Field(default_factory=list)
