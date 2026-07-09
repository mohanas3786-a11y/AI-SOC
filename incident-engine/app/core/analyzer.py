from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.pipeline import Pipeline

from app.database import SessionLocal
from app.models import Incident

logger = logging.getLogger(__name__)

_ASSETS_DIR = Path(__file__).resolve().parent / "assets"
_HARDENED_MODEL_PATH = _ASSETS_DIR / "hardened_phase1_model.joblib"
_UNSUPERVISED_MODEL_PATH = _ASSETS_DIR / "unsupervised_anomaly_detector.joblib"
_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output_artifacts"

THREAT_THRESHOLD = 0.05
SUSPICIOUS_THRESHOLD = 0.30

NSL_KDD_NUMERIC_FEATURES = [
    "duration", "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

NSL_KDD_CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
NSL_KDD_ALL_FEATURES = NSL_KDD_CATEGORICAL_FEATURES + NSL_KDD_NUMERIC_FEATURES

FIELD_NAME_MAP: dict[str, str] = {
    "protocol": "protocol_type",
    "failed_login_count": "num_failed_logins",
    "sudo_attempts": "su_attempted",
    "compromised_count": "num_compromised",
    "root_shell_obtained": "root_shell",
    "file_creations": "num_file_creations",
    "shell_count": "num_shells",
    "access_files_count": "num_access_files",
    "outbound_cmds": "num_outbound_cmds",
    "host_login": "is_host_login",
    "guest_login": "is_guest_login",
    "dst_host_count": "dst_host_count",
    "dst_host_srv_count": "dst_host_srv_count",
    "same_srv_rate": "same_srv_rate",
    "diff_srv_rate": "diff_srv_rate",
    "serror_rate": "serror_rate",
    "srv_serror_rate": "srv_serror_rate",
    "rerror_rate": "rerror_rate",
    "srv_rerror_rate": "srv_rerror_rate",
}

_CLASS_LABELS: list[str] = []

_REVERSE_FIELD_NAME_MAP: dict[str, str] = {v: k for k, v in FIELD_NAME_MAP.items()}


def _resolve_field_name(incoming_key: str) -> str:
    return FIELD_NAME_MAP.get(incoming_key, incoming_key)


def _build_dataframe(log_data: dict[str, Any]) -> pd.DataFrame:
    row: dict[str, Any] = {}
    for feature in NSL_KDD_ALL_FEATURES:
        value = log_data.get(feature)
        if value is None:
            api_key = _REVERSE_FIELD_NAME_MAP.get(feature)
            if api_key:
                value = log_data.get(api_key)
        if value is not None:
            row[feature] = value
        else:
            if feature in NSL_KDD_CATEGORICAL_FEATURES:
                row[feature] = ""
            else:
                row[feature] = float("nan")
    return pd.DataFrame([row])[NSL_KDD_ALL_FEATURES]


def _format_feature_name(raw: str) -> str:
    cleaned = raw
    for prefix in ("numeric__", "categorical__"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]
    if cleaned.startswith("protocol_type_"):
        return f"protocol_type={cleaned.removeprefix('protocol_type_')}"
    if cleaned.startswith("service_"):
        return f"service={cleaned.removeprefix('service_')}"
    if cleaned.startswith("flag_"):
        return f"flag={cleaned.removeprefix('flag_')}"
    return cleaned


def _load_models() -> tuple[Pipeline, RandomForestClassifier, Any, IsolationForest, Any]:
    try:
        supervised_bundle: dict[str, Any] = joblib.load(_HARDENED_MODEL_PATH)
        pipeline: Pipeline = supervised_bundle["model"]
        rf: RandomForestClassifier = pipeline.named_steps["classifier"]
        preprocessor = pipeline.named_steps["preprocessor"]
        global _CLASS_LABELS
        _CLASS_LABELS = [str(cls) for cls in pipeline.classes_]
        logger.info("Supervised model loaded from %s", _HARDENED_MODEL_PATH)
    except Exception:
        logger.exception("Failed to load supervised model from %s", _HARDENED_MODEL_PATH)
        raise

    try:
        anomaly_bundle: dict[str, Any] = joblib.load(_UNSUPERVISED_MODEL_PATH)
        anomaly_detector: IsolationForest = anomaly_bundle["detector"]
        anomaly_preprocessor = anomaly_bundle["preprocessor"]
        logger.info("Unsupervised model loaded from %s", _UNSUPERVISED_MODEL_PATH)
    except Exception:
        logger.exception("Failed to load unsupervised model from %s", _UNSUPERVISED_MODEL_PATH)
        raise

    return pipeline, rf, preprocessor, anomaly_detector, anomaly_preprocessor


_PIPELINE, _RF, _PREPROCESSOR, _ANOMALY_DETECTOR, _ANOMALY_PREPROC = _load_models()
_ENCODED_FEATURE_NAMES = [_format_feature_name(n) for n in _PREPROCESSOR.get_feature_names_out()]
_TREE_EXPLAINER = shap.TreeExplainer(_RF)


def process_and_score_incident(log_data: dict[str, Any]) -> tuple[float, str]:
    """Fast-path: hybrid classification only — no SHAP.

    Returns ``(risk_score, disposition)`` where disposition is one of
    ``"Normal"``, ``"Suspicious"``, or ``"Threat"``.
    """
    df = _build_dataframe(log_data)
    logger.debug("Constructed DataFrame shape=%s", df.shape)

    try:
        proba = _PIPELINE.predict_proba(df[NSL_KDD_ALL_FEATURES])[0]
    except Exception:
        logger.exception("Supervised prediction failed for log_data=%s", log_data)
        raise

    threat_prob = float(proba[_CLASS_LABELS.index("Threat")])
    suspicious_prob = float(proba[_CLASS_LABELS.index("Suspicious")])

    disposition: str = "Normal"
    if threat_prob >= THREAT_THRESHOLD:
        disposition = "Threat"
    elif suspicious_prob >= SUSPICIOUS_THRESHOLD:
        disposition = "Suspicious"

    if disposition == "Normal":
        try:
            transformed = _ANOMALY_PREPROC.transform(df[NSL_KDD_ALL_FEATURES])
            if hasattr(transformed, "toarray"):
                transformed = transformed.toarray()
            anomaly_flag = int(_ANOMALY_DETECTOR.predict(transformed)[0])
            if anomaly_flag == -1:
                disposition = "Suspicious"
                logger.info("IsolationForest flagged sample as anomalous -> overriding to Suspicious")
        except Exception:
            logger.exception("IsolationForest prediction failed, keeping Stage 1 disposition")

    if disposition == "Threat":
        risk_score = max(threat_prob, suspicious_prob)
    elif disposition == "Suspicious":
        risk_score = max(suspicious_prob, 0.30)
    else:
        risk_score = 0.0

    risk_score = max(0.0, min(1.0, risk_score))

    logger.info("Fast-path: disposition=%s risk_score=%.4f", disposition, risk_score)
    return risk_score, disposition


def compute_deep_analysis(
    log_data: dict[str, Any],
    risk_score: float,
    disposition: str,
    ticket_id: str,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    alert_type: str | None = None,
) -> None:
    """Background task: run TreeSHAP and write a deep-analysis ticket to disk."""
    _OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    df = _build_dataframe(log_data)

    shap_values: dict[str, float] = {}
    try:
        transformed_sample = _PREPROCESSOR.transform(df[NSL_KDD_ALL_FEATURES])
        if hasattr(transformed_sample, "toarray"):
            transformed_sample = transformed_sample.toarray()
        transformed_sample = np.asarray(transformed_sample, dtype=np.float64)

        shap_raw = _TREE_EXPLAINER.shap_values(transformed_sample)

        if isinstance(shap_raw, list):
            proba = _PIPELINE.predict_proba(df[NSL_KDD_ALL_FEATURES])[0]
            threat_prob = float(proba[_CLASS_LABELS.index("Threat")])
            suspicious_prob = float(proba[_CLASS_LABELS.index("Suspicious")])

            if disposition == "Normal":
                threat_idx = _CLASS_LABELS.index("Threat")
                suspicious_idx = _CLASS_LABELS.index("Suspicious")
                class_idx = threat_idx if threat_prob >= suspicious_prob else suspicious_idx
            else:
                class_idx = _CLASS_LABELS.index(disposition)
            class_shap = shap_raw[class_idx][0]
        else:
            class_shap = shap_raw[0] if shap_raw.ndim == 2 else shap_raw[0, :, 0]

        positive_indices = np.where(class_shap > 0)[0]
        if len(positive_indices) >= 3:
            top_indices = positive_indices[np.argsort(class_shap[positive_indices])[::-1][:3]]
        else:
            top_indices = np.argsort(np.abs(class_shap))[::-1][:3]

        for idx in top_indices:
            name = _ENCODED_FEATURE_NAMES[int(idx)]
            shap_values[name] = round(float(class_shap[int(idx)]), 6)
    except Exception:
        logger.exception("SHAP explanation failed for ticket %s", ticket_id)

    lines = [
        f"# Deep Analysis — Ticket {ticket_id}",
        "",
        f"**Risk Score:** `{risk_score:.4f}`",
        f"**Disposition:** `{disposition}`",
        "",
    ]
    if source_ip:
        lines.append(f"**Source IP:** `{source_ip}`")
    if destination_ip:
        lines.append(f"**Destination IP:** `{destination_ip}`")
    if alert_type:
        lines.append(f"**Alert Type:** `{alert_type}`")
    lines += [
        "",
        "### Top-3 Contributing Factors (SHAP)",
        "",
    ]
    if shap_values:
        for rank, (feature, impact) in enumerate(shap_values.items(), start=1):
            lines.append(f"{rank}. `{feature}` — SHAP impact `{impact:+.6f}`")
    else:
        lines.append("SHAP computation was not available for this transaction.")

    lines.append("")

    ticket_path = _OUTPUT_DIR / f"deep_analysis_{ticket_id}.md"
    ticket_path.write_text("\n".join(lines), encoding="utf-8")

    try:
        db = SessionLocal()
        incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
        if incident:
            incident.risk_score = risk_score
            incident.disposition = disposition
            incident.top_contributing_factors = shap_values
        else:
            incident = Incident(
                ticket_id=ticket_id,
                source_ip=source_ip or "unknown",
                destination_ip=destination_ip or "unknown",
                alert_type=alert_type or "unknown",
                risk_score=risk_score,
                disposition=disposition,
                top_contributing_factors=shap_values,
            )
            db.add(incident)
        db.commit()
        logger.info("Incident %s persisted to database", ticket_id)
    except Exception:
        logger.exception("Failed to persist incident %s to database", ticket_id)
    finally:
        db.close()



