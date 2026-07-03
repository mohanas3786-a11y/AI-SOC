from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split


MODEL_FEATURE_COLUMNS = [
    "packet_length",
    "protocol_type",
    "source_port",
    "destination_port",
    "tcp_flags",
]
MODEL_ARTIFACT_PATH = Path("random_forest_traffic.joblib")
WHITELIST_PATH = Path("whitelist.json")
DEFAULT_DECISION_THRESHOLDS = {"Threat": 0.2, "Suspicious": 0.5}
PROTOCOL_TYPE_MAP = {"icmp": 0, "other": 0, "tcp": 1, "udp": 2}
TCP_FLAG_MAP = {
    "SF": 0x12,
    "S0": 0x02,
    "REJ": 0x04,
    "RSTO": 0x14,
    "RSTR": 0x14,
    "RSTOS0": 0x06,
    "RSTRH": 0x14,
    "SH": 0x11,
    "SHR": 0x14,
    "S1": 0x12,
    "S2": 0x12,
    "S3": 0x12,
    "OTH": 0x00,
}
SERVICE_PORT_MAP = {
    "http": 80,
    "private": 0,
    "domain_u": 53,
    "smtp": 25,
    "ftp_data": 20,
    "eco_i": 0,
    "other": 0,
    "ecr_i": 0,
    "telnet": 23,
    "finger": 79,
    "ftp": 21,
    "auth": 113,
    "pop_3": 110,
    "irc": 194,
    "z39_50": 210,
    "uucp": 540,
    "courier": 0,
    "bgp": 179,
    "whois": 43,
    "iso_tsap": 102,
    "uucp_path": 117,
    "nnsp": 433,
    "vmnet": 175,
    "domain": 53,
    "ctf": 84,
    "urp_i": 0,
    "sunrpc": 111,
    "csnet_ns": 105,
    "supdup": 95,
    "http_443": 443,
    "efs": 520,
    "klogin": 543,
    "kshell": 544,
    "name": 42,
    "hostnames": 101,
    "mtp": 57,
    "sql_net": 1521,
    "netbios_dgm": 138,
    "ldap": 389,
    "netstat": 15,
    "urh_i": 0,
    "x11": 6000,
    "exec": 512,
    "netbios_ssn": 139,
    "netbios_ns": 137,
    "imap4": 143,
    "login": 513,
    "link": 24554,
    "printer": 515,
    "time": 37,
    "gopher": 70,
    "remote_job": 514,
    "ssh": 22,
    "tim_i": 0,
    "red_i": 0,
    "pm_dump": 0,
    "tftp_u": 69,
    "rje": 77,
    "shell": 514,
    "ntp_u": 123,
    "discard": 9,
    "nntp": 119,
    "http_8001": 8001,
    "aol": 5190,
    "harvest": 0,
    "systat": 11,
}
ATTACK_CATEGORY_MAP = {
    "normal": "Normal",
    "back": "Threat",
    "buffer_overflow": "Threat",
    "ftp_write": "Suspicious",
    "guess_passwd": "Threat",
    "imap": "Suspicious",
    "ipsweep": "Suspicious",
    "land": "Threat",
    "loadmodule": "Threat",
    "multihop": "Suspicious",
    "neptune": "Threat",
    "nmap": "Suspicious",
    "perl": "Threat",
    "phf": "Threat",
    "pod": "Threat",
    "portsweep": "Suspicious",
    "rootkit": "Threat",
    "satan": "Suspicious",
    "smurf": "Threat",
    "spy": "Threat",
    "teardrop": "Threat",
    "warezclient": "Suspicious",
    "warezmaster": "Threat",
}
CLASS_LABELS = ["Normal", "Suspicious", "Threat"]
_loaded_model_bundle: dict[str, Any] | None = None


def analyze_drddos_dns_dataset(dataset_path: str | Path) -> dict[str, Any]:
    df = pd.read_csv(dataset_path)
    numeric_df = df.select_dtypes(include=[np.number])
    inf_count = int(np.isinf(numeric_df.to_numpy(dtype=np.float64, copy=False)).sum())
    return {
        "shape": tuple(df.shape),
        "columns": list(df.columns),
        "null_counts": df.isna().sum().to_dict(),
        "duplicate_rows": int(df.duplicated().sum()),
        "label_distribution": df["label"].astype(str).str.strip().value_counts().to_dict(),
        "infinite_values": inf_count,
    }


def analyze_nsl_kdd_dataset(dataset_path: str | Path) -> dict[str, Any]:
    column_names = [
        "duration",
        "protocol_type",
        "service",
        "flag",
        "src_bytes",
        "dst_bytes",
        "land",
        "wrong_fragment",
        "urgent",
        "hot",
        "num_failed_logins",
        "logged_in",
        "num_compromised",
        "root_shell",
        "su_attempted",
        "num_root",
        "num_file_creations",
        "num_shells",
        "num_access_files",
        "num_outbound_cmds",
        "is_host_login",
        "is_guest_login",
        "count",
        "srv_count",
        "serror_rate",
        "srv_serror_rate",
        "rerror_rate",
        "srv_rerror_rate",
        "same_srv_rate",
        "diff_srv_rate",
        "srv_diff_host_rate",
        "dst_host_count",
        "dst_host_srv_count",
        "dst_host_same_srv_rate",
        "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate",
        "dst_host_srv_serror_rate",
        "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate",
        "label",
        "difficulty",
    ]
    df = pd.read_csv(dataset_path, names=column_names)
    numeric_df = df.select_dtypes(include=[np.number])
    inf_count = int(np.isinf(numeric_df.to_numpy(dtype=np.float64, copy=False)).sum())
    return {
        "shape": tuple(df.shape),
        "null_counts": df.isna().sum().to_dict(),
        "duplicate_rows": int(df.duplicated().sum()),
        "label_distribution": df["label"].astype(str).str.strip().value_counts().head(10).to_dict(),
        "infinite_values": inf_count,
    }


def clean_drddos_dns_dataset(df: pd.DataFrame) -> pd.DataFrame:
    cleaned_df = df.copy()
    cleaned_df.columns = [column.strip().lower() for column in cleaned_df.columns]
    cleaned_df["label"] = cleaned_df["label"].astype(str).str.strip()

    numeric_columns = [column for column in cleaned_df.columns if column != "label"]
    cleaned_df[numeric_columns] = cleaned_df[numeric_columns].apply(pd.to_numeric, errors="coerce")
    cleaned_df[numeric_columns] = cleaned_df[numeric_columns].replace([np.inf, -np.inf], np.nan)

    cleaned_df = cleaned_df.drop_duplicates().dropna()

    float_columns = cleaned_df.select_dtypes(include=["float64"]).columns
    int_columns = cleaned_df.select_dtypes(include=["int64"]).columns
    if len(float_columns) > 0:
        cleaned_df[float_columns] = cleaned_df[float_columns].astype(np.float32)
    if len(int_columns) > 0:
        cleaned_df[int_columns] = cleaned_df[int_columns].astype(np.int32)

    return cleaned_df.reset_index(drop=True)


def clean_nsl_kdd_dataset(df: pd.DataFrame) -> pd.DataFrame:
    cleaned_df = df.copy()
    cleaned_df.columns = [str(column).strip().lower() for column in cleaned_df.columns]
    object_columns = cleaned_df.select_dtypes(include=["object"]).columns
    for column in object_columns:
        cleaned_df[column] = cleaned_df[column].astype(str).str.strip()

    numeric_columns = [column for column in cleaned_df.columns if column not in {"protocol_type", "service", "flag", "label"}]
    cleaned_df[numeric_columns] = cleaned_df[numeric_columns].apply(pd.to_numeric, errors="coerce")
    cleaned_df[numeric_columns] = cleaned_df[numeric_columns].replace([np.inf, -np.inf], np.nan)

    cleaned_df = cleaned_df.drop_duplicates().dropna()

    float_columns = cleaned_df.select_dtypes(include=["float64"]).columns
    int_columns = cleaned_df.select_dtypes(include=["int64"]).columns
    if len(float_columns) > 0:
        cleaned_df[float_columns] = cleaned_df[float_columns].astype(np.float32)
    if len(int_columns) > 0:
        cleaned_df[int_columns] = cleaned_df[int_columns].astype(np.int32)

    return cleaned_df.reset_index(drop=True)


def prepare_drddos_dns_features(dataset_path: str | Path) -> tuple[pd.DataFrame, pd.Series, dict[str, Any]]:
    raw_df = pd.read_csv(dataset_path)
    cleaned_df = clean_drddos_dns_dataset(raw_df)

    protocol_numeric = cleaned_df["protocol"].astype(np.int32)
    protocol_type = np.where(protocol_numeric == 6, 1, np.where(protocol_numeric == 17, 2, 0)).astype(np.uint32)
    packet_length = (
        cleaned_df["total_forward_packets_length"] + cleaned_df["total_backward_packets_length"]
    ).clip(lower=0).astype(np.uint32)

    features = pd.DataFrame(
        {
            "packet_length": packet_length,
            "protocol_type": protocol_type,
            # The dataset has flow-level aggregates but not raw ports/TCP flags.
            "source_port": np.zeros(len(cleaned_df), dtype=np.uint32),
            "destination_port": np.zeros(len(cleaned_df), dtype=np.uint32),
            "tcp_flags": np.zeros(len(cleaned_df), dtype=np.uint32),
        },
        copy=False,
    )
    labels = cleaned_df["label"].str.upper().map({"BENIGN": "Normal", "DRDOS_DNS": "Threat"}).fillna("Threat")

    analysis = {
        "raw_rows": int(len(raw_df)),
        "clean_rows": int(len(cleaned_df)),
        "dropped_rows": int(len(raw_df) - len(cleaned_df)),
        "label_distribution": labels.value_counts().to_dict(),
    }
    return features[MODEL_FEATURE_COLUMNS], labels, analysis


def prepare_nsl_kdd_features(dataset_path: str | Path) -> tuple[pd.DataFrame, pd.Series]:
    column_names = [
        "duration",
        "protocol_type",
        "service",
        "flag",
        "src_bytes",
        "dst_bytes",
        "land",
        "wrong_fragment",
        "urgent",
        "hot",
        "num_failed_logins",
        "logged_in",
        "num_compromised",
        "root_shell",
        "su_attempted",
        "num_root",
        "num_file_creations",
        "num_shells",
        "num_access_files",
        "num_outbound_cmds",
        "is_host_login",
        "is_guest_login",
        "count",
        "srv_count",
        "serror_rate",
        "srv_serror_rate",
        "rerror_rate",
        "srv_rerror_rate",
        "same_srv_rate",
        "diff_srv_rate",
        "srv_diff_host_rate",
        "dst_host_count",
        "dst_host_srv_count",
        "dst_host_same_srv_rate",
        "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate",
        "dst_host_srv_serror_rate",
        "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate",
        "label",
        "difficulty",
    ]
    raw_df = pd.read_csv(dataset_path, names=column_names)
    df = clean_nsl_kdd_dataset(raw_df)

    features = pd.DataFrame(
        {
            "packet_length": (df["src_bytes"] + df["dst_bytes"]).clip(lower=0).astype(np.uint32),
            "protocol_type": df["protocol_type"].str.lower().map(PROTOCOL_TYPE_MAP).fillna(0).astype(np.uint32),
            "source_port": np.zeros(len(df), dtype=np.uint32),
            # Approximate destination ports from NSL-KDD service labels.
            "destination_port": df["service"].str.lower().map(SERVICE_PORT_MAP).fillna(0).astype(np.uint32),
            "tcp_flags": df["flag"].str.upper().map(TCP_FLAG_MAP).fillna(0).astype(np.uint32),
        },
        copy=False,
    )
    labels = df["label"].str.lower().str.rstrip(".").map(ATTACK_CATEGORY_MAP).fillna("Threat")
    return features[MODEL_FEATURE_COLUMNS], labels


def prepare_nsl_kdd_features_with_summary(dataset_path: str | Path) -> tuple[pd.DataFrame, pd.Series, dict[str, Any]]:
    column_names = [
        "duration",
        "protocol_type",
        "service",
        "flag",
        "src_bytes",
        "dst_bytes",
        "land",
        "wrong_fragment",
        "urgent",
        "hot",
        "num_failed_logins",
        "logged_in",
        "num_compromised",
        "root_shell",
        "su_attempted",
        "num_root",
        "num_file_creations",
        "num_shells",
        "num_access_files",
        "num_outbound_cmds",
        "is_host_login",
        "is_guest_login",
        "count",
        "srv_count",
        "serror_rate",
        "srv_serror_rate",
        "rerror_rate",
        "srv_rerror_rate",
        "same_srv_rate",
        "diff_srv_rate",
        "srv_diff_host_rate",
        "dst_host_count",
        "dst_host_srv_count",
        "dst_host_same_srv_rate",
        "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate",
        "dst_host_srv_serror_rate",
        "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate",
        "label",
        "difficulty",
    ]
    raw_df = pd.read_csv(dataset_path, names=column_names)
    cleaned_df = clean_nsl_kdd_dataset(raw_df)
    features, labels = prepare_nsl_kdd_features(dataset_path)
    summary = {
        "raw_rows": int(len(raw_df)),
        "clean_rows": int(len(cleaned_df)),
        "dropped_rows": int(len(raw_df) - len(cleaned_df)),
        "label_distribution": labels.value_counts().to_dict(),
    }
    return features, labels, summary


def train_random_forest_template(
    dataset_path: str | Path,
    model_output_path: str | Path = MODEL_ARTIFACT_PATH,
) -> RandomForestClassifier:
    x_data, y_data = prepare_nsl_kdd_features(dataset_path)
    x_train, x_test, y_train, y_test = train_test_split(
        x_data,
        y_data,
        test_size=0.2,
        random_state=42,
        stratify=y_data,
    )
    model = RandomForestClassifier(
        n_estimators=400,
        max_depth=None,
        min_samples_leaf=1,
        n_jobs=-1,
        class_weight="balanced_subsample",
        random_state=42,
    )
    model.fit(x_train, y_train)
    accuracy = model.score(x_test, y_test)
    print(f"Validation accuracy: {accuracy:.4f}")
    save_model(model, model_output_path)
    return model


def train_random_forest_on_nsl_kdd(
    train_dataset_path: str | Path,
    test_dataset_path: str | Path,
    model_output_path: str | Path = MODEL_ARTIFACT_PATH,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    x_train, y_train, train_summary = prepare_nsl_kdd_features_with_summary(train_dataset_path)
    x_test, y_test, test_summary = prepare_nsl_kdd_features_with_summary(test_dataset_path)
    model = RandomForestClassifier(
        n_estimators=400,
        max_depth=None,
        min_samples_leaf=1,
        n_jobs=-1,
        class_weight="balanced_subsample",
        random_state=42,
    )
    model.fit(x_train, y_train)
    x_test_frame = pd.DataFrame(x_test, columns=MODEL_FEATURE_COLUMNS, copy=False)
    y_pred, _ = _predict_labels_with_thresholds(model, x_test_frame, DEFAULT_DECISION_THRESHOLDS)
    metrics = {
        "accuracy": float(np.mean(np.asarray(y_pred) == np.asarray(y_test))),
        "classification_report": classification_report(y_test, y_pred, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=CLASS_LABELS).tolist(),
        "train_summary": train_summary,
        "test_summary": test_summary,
        "decision_thresholds": DEFAULT_DECISION_THRESHOLDS,
    }
    save_model(model, model_output_path, decision_thresholds=DEFAULT_DECISION_THRESHOLDS)
    return model, metrics


def train_random_forest_from_drddos_dns(
    dataset_path: str | Path,
    model_output_path: str | Path = MODEL_ARTIFACT_PATH,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    x_data, y_data, cleaning_summary = prepare_drddos_dns_features(dataset_path)
    x_train, x_test, y_train, y_test = train_test_split(
        x_data,
        y_data,
        test_size=0.2,
        random_state=42,
        stratify=y_data,
    )
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=16,
        min_samples_leaf=2,
        n_jobs=-1,
        class_weight="balanced_subsample",
        random_state=42,
    )
    model.fit(x_train, y_train)
    y_pred = model.predict(x_test)
    metrics = {
        "accuracy": float(model.score(x_test, y_test)),
        "classification_report": classification_report(y_test, y_pred, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=CLASS_LABELS).tolist(),
        "cleaning_summary": cleaning_summary,
    }
    save_model(model, model_output_path)
    return model, metrics


def save_model(
    model: RandomForestClassifier,
    model_output_path: str | Path = MODEL_ARTIFACT_PATH,
    decision_thresholds: dict[str, float] | None = None,
) -> None:
    artifact_bundle = {
        "model": model,
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "decision_thresholds": decision_thresholds or DEFAULT_DECISION_THRESHOLDS,
    }
    joblib.dump(artifact_bundle, model_output_path)


def load_model_bundle(model_path: str | Path = MODEL_ARTIFACT_PATH) -> dict[str, Any]:
    global _loaded_model_bundle
    if _loaded_model_bundle is None:
        loaded_artifact = joblib.load(model_path)
        if isinstance(loaded_artifact, dict) and "model" in loaded_artifact:
            _loaded_model_bundle = loaded_artifact
        else:
            _loaded_model_bundle = {
                "model": loaded_artifact,
                "feature_columns": MODEL_FEATURE_COLUMNS,
                "decision_thresholds": DEFAULT_DECISION_THRESHOLDS,
            }
    return _loaded_model_bundle


def load_model(model_path: str | Path = MODEL_ARTIFACT_PATH) -> RandomForestClassifier:
    return load_model_bundle(model_path)["model"]


def load_whitelist(whitelist_path: str | Path = WHITELIST_PATH) -> set[str]:
    whitelist_file = Path(whitelist_path)
    if not whitelist_file.exists():
        return set()

    with whitelist_file.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if isinstance(data, dict):
        entries = data.get("destination_ips", [])
    else:
        entries = data
    return {str(entry).strip() for entry in entries if str(entry).strip()}


def _extract_destination_ip(features_array: Any) -> str | None:
    if isinstance(features_array, dict):
        destination_ip = features_array.get("destination_ip")
        return str(destination_ip) if destination_ip else None

    if isinstance(features_array, tuple) and len(features_array) == 2:
        _, destination_ip = features_array
        return str(destination_ip) if destination_ip else None

    return None


def _extract_feature_matrix(features_array: Any) -> np.ndarray:
    if isinstance(features_array, dict):
        raw_features = features_array.get("features", [])
    elif isinstance(features_array, tuple) and len(features_array) == 2:
        raw_features = features_array[0]
    else:
        raw_features = features_array

    matrix = np.asarray(raw_features, dtype=np.uint32)
    if matrix.ndim == 1:
        matrix = matrix.reshape(1, -1)
    if matrix.shape[1] != len(MODEL_FEATURE_COLUMNS):
        raise ValueError(
            f"Expected {len(MODEL_FEATURE_COLUMNS)} model features per row, received shape {matrix.shape}"
        )
    return matrix


def _reduce_predictions(predictions: Iterable[str], probabilities: np.ndarray) -> tuple[str, float]:
    prediction_list = [str(prediction) for prediction in predictions]
    if len(prediction_list) == 1:
        confidence_score = float(np.max(probabilities[0]))
        return prediction_list[0], confidence_score

    severity_rank = {"Normal": 0, "Suspicious": 1, "Threat": 2}
    selected_index = max(range(len(prediction_list)), key=lambda idx: severity_rank.get(prediction_list[idx], -1))
    confidence_score = float(np.max(probabilities[selected_index]))
    return prediction_list[selected_index], confidence_score


def _predict_labels_with_thresholds(
    model: RandomForestClassifier,
    feature_frame: pd.DataFrame,
    decision_thresholds: dict[str, float],
) -> tuple[list[str], np.ndarray]:
    probabilities = model.predict_proba(feature_frame)
    class_names = [str(class_name) for class_name in model.classes_]
    thresholded_predictions: list[str] = []

    for row in probabilities:
        row_map = {class_name: float(probability) for class_name, probability in zip(class_names, row)}
        if row_map.get("Threat", 0.0) >= decision_thresholds.get("Threat", 1.0):
            thresholded_predictions.append("Threat")
            continue
        if row_map.get("Suspicious", 0.0) >= decision_thresholds.get("Suspicious", 1.0):
            thresholded_predictions.append("Suspicious")
            continue
        thresholded_predictions.append(class_names[int(np.argmax(row))])

    return thresholded_predictions, probabilities


def _predict_with_thresholds(
    model: RandomForestClassifier,
    feature_frame: pd.DataFrame,
    decision_thresholds: dict[str, float],
) -> tuple[str, float]:
    thresholded_predictions, probabilities = _predict_labels_with_thresholds(
        model,
        feature_frame,
        decision_thresholds,
    )
    return _reduce_predictions(thresholded_predictions, probabilities)


def classify_traffic(features_array: Any) -> tuple[str, float]:
    destination_ip = _extract_destination_ip(features_array)
    if destination_ip and destination_ip in load_whitelist():
        return "Normal", 1.0

    model_bundle = load_model_bundle()
    model = model_bundle["model"]
    decision_thresholds = model_bundle.get("decision_thresholds", DEFAULT_DECISION_THRESHOLDS)
    feature_matrix = _extract_feature_matrix(features_array)
    feature_frame = pd.DataFrame(feature_matrix, columns=MODEL_FEATURE_COLUMNS, copy=False)
    return _predict_with_thresholds(model, feature_frame, decision_thresholds)


if __name__ == "__main__":
    sample_model_input = {
        "features": np.array([[40, 1, 1234, 80, 18]], dtype=np.uint32),
        "destination_ip": "192.168.1.10",
    }
    print(
        "Training template usage:\n"
        "model = train_random_forest_template('KDDTrain+.txt')\n"
        "save_model(model, 'random_forest_traffic.joblib')\n"
        "predicted_label, confidence = classify_traffic(sample_model_input)"
    )
