from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient


def test_health(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"


def test_analyze_normal(client: TestClient) -> None:
    payload: dict[str, Any] = {
        "ticket_id": "INC-TEST-001",
        "source_ip": "192.168.1.100",
        "destination_ip": "10.0.0.5",
        "alert_type": "dos",
        "log_data": {
            "protocol_type": "tcp",
            "service": "http",
            "flag": "SF",
            "src_bytes": 100,
            "dst_bytes": 200,
            "count": 1,
            "srv_count": 1,
            "serror_rate": 0.0,
            "srv_serror_rate": 0.0,
            "rerror_rate": 0.0,
            "srv_rerror_rate": 0.0,
            "same_srv_rate": 1.0,
            "diff_srv_rate": 0.0,
            "srv_diff_host_rate": 0.0,
            "dst_host_count": 10,
            "dst_host_srv_count": 10,
            "dst_host_same_srv_rate": 1.0,
            "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 0.0,
            "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 0.0,
            "dst_host_srv_rerror_rate": 0.0,
        },
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ticket_id"] == "INC-TEST-001"
    assert isinstance(data["risk_score"], float)
    assert isinstance(data["is_threat"], bool)


def test_list_alerts(client: TestClient) -> None:
    payload: dict[str, Any] = {
        "ticket_id": "INC-LIST-001",
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
        "alert_type": "network_scan",
        "log_data": {
            "protocol_type": "tcp",
            "service": "http",
            "flag": "S0",
            "src_bytes": 0, "dst_bytes": 0,
            "count": 1, "srv_count": 1,
            "serror_rate": 1.0, "srv_serror_rate": 1.0,
            "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "same_srv_rate": 1.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
            "dst_host_count": 1, "dst_host_srv_count": 1,
            "dst_host_same_srv_rate": 1.0, "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0, "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 1.0, "dst_host_srv_serror_rate": 1.0,
            "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
        },
    }
    client.post("/api/v1/analyze", json=payload)

    resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, dict)
    assert "incidents" in body
    assert isinstance(body["incidents"], list)
    assert len(body["incidents"]) == 1
    assert body["incidents"][0]["ticket_id"] == "INC-LIST-001"


def test_list_alerts_with_filters(client: TestClient) -> None:
    resp = client.get("/api/v1/alerts?disposition=Threat&limit=5")
    assert resp.status_code == 200
    body = resp.json()
    assert "incidents" in body
    assert isinstance(body["incidents"], list)


def test_mitigate(client: TestClient) -> None:
    payload = {
        "ticket_id": "INC-MIT-001",
        "action": "block_ip",
        "target_ip": "10.0.0.99",
        "alert_type": "dos",
    }
    resp = client.post("/api/v1/mitigate", json=payload)
    assert resp.status_code == 202
    data = resp.json()
    assert data["ticket_id"] == "INC-MIT-001"
    assert data["status"] in ("completed", "failed")
