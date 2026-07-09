from __future__ import annotations

from typing import Any

import pytest

from app.core.analyzer import _build_dataframe, process_and_score_incident


def test_build_dataframe_minimal() -> None:
    log_data: dict[str, Any] = {
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
        "src_bytes": 100,
        "dst_bytes": 200,
    }
    df = _build_dataframe(log_data)
    assert df.shape[0] == 1
    for col in ("protocol_type", "service", "flag", "src_bytes", "dst_bytes"):
        assert col in df.columns


def test_build_dataframe_with_field_name_map() -> None:
    log_data: dict[str, Any] = {
        "protocol": "tcp",
        "service": "http",
        "flag": "SF",
        "failed_login_count": 5,
    }
    df = _build_dataframe(log_data)
    assert df.shape[0] == 1
    assert "protocol_type" in df.columns
    assert df["num_failed_logins"].iloc[0] == 5


def test_build_dataframe_missing_categorical_defaults_to_empty() -> None:
    log_data: dict[str, Any] = {"src_bytes": 100}
    df = _build_dataframe(log_data)
    assert df["protocol_type"].iloc[0] == ""
    assert df["service"].iloc[0] == ""
    assert df["flag"].iloc[0] == ""


def test_process_and_score_returns_tuple() -> None:
    log_data: dict[str, Any] = {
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
    }
    risk_score, disposition = process_and_score_incident(log_data)
    assert isinstance(risk_score, float)
    assert disposition in ("Normal", "Suspicious", "Threat")
    assert 0.0 <= risk_score <= 1.0
