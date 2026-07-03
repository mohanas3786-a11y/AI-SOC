from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import numpy as np
import pandas as pd

from data_utils import FEATURE_COLUMNS, TEST_DATASET_PATH, load_nsl_kdd_dataframe, prepare_labels
from explainability_engine import OperationalAlertExplainer
from hybrid_engine import build_runtime_hybrid_classifier
from intel_enricher import enrich_incident, render_threat_intel_markdown
from production_gateway import process_packet_safe


INCIDENT_TICKETS_DIR = Path("incident_tickets")
SIMULATION_SAMPLE_SIZE = 20


@dataclass
class IncidentTicket:
    incident_id: str
    ingestion_timestamp: str
    source_bytes: float
    destination_bytes: float
    service_type: str
    flag: str
    gateway_disposition: str
    security_disposition_tier: str
    disposition_source: str
    risk_score: float
    root_cause_indicators: list[dict[str, Any]]
    traffic_context: dict[str, Any]
    threat_intelligence: dict[str, Any] | None = None


def get_runtime_components() -> tuple[Any, OperationalAlertExplainer]:
    classifier = build_runtime_hybrid_classifier()
    explainer = OperationalAlertExplainer()
    return classifier, explainer


def classify_with_context(classifier: Any, packet_dataframe: pd.DataFrame) -> tuple[str, str, float]:
    packet_features = packet_dataframe[FEATURE_COLUMNS].copy()
    probabilities = classifier.supervised_pipeline.predict_proba(packet_features)[0]
    stage1_prediction = str(classifier.custom_supervised_predict(np.asarray([probabilities]))[0])

    label_to_index = classifier.label_to_index
    if stage1_prediction == "Threat":
        return "Threat", "Supervised Threshold", float(probabilities[label_to_index["Threat"]])
    if stage1_prediction == "Suspicious":
        return "Suspicious", "Supervised Threshold", float(probabilities[label_to_index["Suspicious"]])

    transformed = classifier.anomaly_preprocessor.transform(packet_features)
    anomaly_flag = int(classifier.anomaly_detector.predict(transformed)[0])
    if anomaly_flag == -1:
        anomaly_score = float(classifier.anomaly_detector.score_samples(transformed)[0])
        anomaly_confidence = float(1.0 / (1.0 + np.exp(anomaly_score)))
        return "Suspicious", "Isolation Forest", anomaly_confidence

    return "Normal", "Supervised + Isolation Forest", float(probabilities[label_to_index["Normal"]])


def build_incident_ticket(
    packet_dataframe: pd.DataFrame,
    gateway_disposition: str,
    disposition: str,
    disposition_source: str,
    risk_score: float,
    explanation: dict[str, Any],
) -> IncidentTicket:
    row = packet_dataframe.iloc[0]
    return IncidentTicket(
        incident_id=str(uuid4()),
        ingestion_timestamp=datetime.now(UTC).isoformat(),
        source_bytes=float(row.get("src_bytes", 0)),
        destination_bytes=float(row.get("dst_bytes", 0)),
        service_type=str(row.get("service", "unknown")),
        flag=str(row.get("flag", "unknown")),
        gateway_disposition=gateway_disposition,
        security_disposition_tier=disposition,
        disposition_source=disposition_source,
        risk_score=float(risk_score),
        root_cause_indicators=explanation["top_features"],
        traffic_context={
            "protocol_type": row.get("protocol_type", "unknown"),
            "service": row.get("service", "unknown"),
            "flag": row.get("flag", "unknown"),
            "count": float(row.get("count", 0)),
            "srv_count": float(row.get("srv_count", 0)),
            "serror_rate": float(row.get("serror_rate", 0)),
            "diff_srv_rate": float(row.get("diff_srv_rate", 0)),
            "dst_host_diff_srv_rate": float(row.get("dst_host_diff_srv_rate", 0)),
            "num_failed_logins": float(row.get("num_failed_logins", 0)),
            "logged_in": float(row.get("logged_in", 0)),
            "is_guest_login": float(row.get("is_guest_login", 0)),
            "root_shell": float(row.get("root_shell", 0)),
            "su_attempted": float(row.get("su_attempted", 0)),
        },
    )


def generate_analyst_brief(ticket: IncidentTicket) -> str:
    indicator_lines = [
        f"{item['rank']}. `{item['feature']}` with impact `{item['impact']:+.6f}`"
        for item in ticket.root_cause_indicators
    ]
    lines = [
        f"# Incident {ticket.incident_id}",
        "",
        f"**Ingestion Timestamp:** `{ticket.ingestion_timestamp}`",
        f"**Gateway Disposition:** `{ticket.gateway_disposition}`",
        f"**Disposition:** `{ticket.security_disposition_tier}`",
        f"**Disposition Source:** `{ticket.disposition_source}`",
        f"**Risk Score:** `{ticket.risk_score:.4f}`",
        "",
        "## Traffic Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Source Bytes | `{ticket.source_bytes}` |",
        f"| Destination Bytes | `{ticket.destination_bytes}` |",
        f"| Service Type | `{ticket.service_type}` |",
        f"| Flag | `{ticket.flag}` |",
        "",
        "## Root Cause Indicators",
        "",
        *indicator_lines,
    ]

    if ticket.threat_intelligence:
        lines.extend(["", render_threat_intel_markdown(ticket.threat_intelligence)])

    return "\n".join(lines)


def save_ticket(ticket: IncidentTicket, output_directory: Path = INCIDENT_TICKETS_DIR) -> Path:
    output_directory.mkdir(parents=True, exist_ok=True)
    output_path = output_directory / f"{ticket.incident_id}.md"
    output_path.write_text(generate_analyst_brief(ticket), encoding="utf-8-sig")
    return output_path


def run_incident_simulation(sample_size: int = SIMULATION_SAMPLE_SIZE) -> None:
    classifier, explainer = get_runtime_components()
    test_df = load_nsl_kdd_dataframe(TEST_DATASET_PATH)
    y_test = prepare_labels(test_df)

    high_risk_pool = test_df.loc[y_test != "Normal"].copy()
    sample_df = high_risk_pool.sample(n=min(sample_size, len(high_risk_pool)), random_state=42).reset_index(drop=True)

    created_paths: list[Path] = []
    for index in range(len(sample_df)):
        packet_df = sample_df.iloc[[index]].copy()
        gateway_disposition = process_packet_safe(packet_df)
        if gateway_disposition == "Normal":
            continue

        contextual_disposition, disposition_source, risk_score = classify_with_context(classifier, packet_df)
        final_disposition = gateway_disposition if gateway_disposition == contextual_disposition else contextual_disposition
        explanation = explainer.explain_structured(packet_df)
        ticket = build_incident_ticket(
            packet_dataframe=packet_df,
            gateway_disposition=gateway_disposition,
            disposition=final_disposition,
            disposition_source=disposition_source,
            risk_score=risk_score,
            explanation=explanation,
        )
        ticket.threat_intelligence = enrich_incident(ticket)
        created_paths.append(save_ticket(ticket))

    print("## Incident Manager Simulation")
    print()
    print(f"Sampled high-risk packets: `{len(sample_df)}`")
    print(f"Incident tickets created: `{len(created_paths)}`")
    print(f"Output directory: `{INCIDENT_TICKETS_DIR.resolve()}`")
    if created_paths:
        print()
        print("Sample tickets:")
        for path in created_paths[:5]:
            print(f"- `{path.name}`")


if __name__ == "__main__":
    run_incident_simulation()
