from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from data_utils import (
    CATEGORICAL_FEATURES,
    CLASS_LABELS,
    FEATURE_COLUMNS,
    NUMERICAL_FEATURES,
    TEST_DATASET_PATH,
    TRAIN_DATASET_PATH,
    create_preprocessor,
    load_nsl_kdd_dataframe,
    prepare_labels,
)


HARDENED_MODEL_ARTIFACT_PATH = Path("hardened_phase1_model.joblib")
UNSUPERVISED_MODEL_PATH = Path("unsupervised_anomaly_detector.joblib")
HYBRID_REPORT_PATH = Path("hybrid_engine_report.json")
THREAT_THRESHOLD = 0.05
SUSPICIOUS_THRESHOLD = 0.30
CONTAMINATION_CANDIDATES = [0.01, 0.02, 0.03, 0.05, 0.08]


class OperationalSecurityClassifier:
    def __init__(
        self,
        supervised_pipeline: Pipeline,
        anomaly_preprocessor: ColumnTransformer,
        anomaly_detector: IsolationForest,
        threat_threshold: float = THREAT_THRESHOLD,
        suspicious_threshold: float = SUSPICIOUS_THRESHOLD,
    ) -> None:
        self.supervised_pipeline = supervised_pipeline
        self.anomaly_preprocessor = anomaly_preprocessor
        self.anomaly_detector = anomaly_detector
        self.threat_threshold = threat_threshold
        self.suspicious_threshold = suspicious_threshold
        self.class_labels = [str(label) for label in supervised_pipeline.classes_]
        self.label_to_index = {label: index for index, label in enumerate(self.class_labels)}

    def custom_supervised_predict(self, probabilities: np.ndarray) -> np.ndarray:
        predictions: list[str] = []
        threat_index = self.label_to_index["Threat"]
        suspicious_index = self.label_to_index["Suspicious"]

        for row in probabilities:
            if float(row[threat_index]) >= self.threat_threshold:
                predictions.append("Threat")
            elif float(row[suspicious_index]) >= self.suspicious_threshold:
                predictions.append("Suspicious")
            else:
                predictions.append("Normal")
        return np.asarray(predictions, dtype=object)

    def predict_hybrid(self, x_new: pd.DataFrame) -> np.ndarray:
        probabilities = self.supervised_pipeline.predict_proba(x_new)
        stage1_predictions = self.custom_supervised_predict(probabilities)

        normal_mask = stage1_predictions == "Normal"
        if np.any(normal_mask):
            normal_candidates = x_new.loc[normal_mask, FEATURE_COLUMNS]
            transformed_candidates = self.anomaly_preprocessor.transform(normal_candidates)
            anomaly_predictions = self.anomaly_detector.predict(transformed_candidates)
            stage1_predictions[normal_mask] = np.where(anomaly_predictions == -1, "Suspicious", "Normal")

        return stage1_predictions


def load_hardened_artifact(model_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH) -> dict[str, Any]:
    artifact_bundle = joblib.load(model_path)
    if not isinstance(artifact_bundle, dict) or "model" not in artifact_bundle:
        raise ValueError("Expected a dict-based hardened model artifact with a fitted pipeline under 'model'.")
    return artifact_bundle


def create_anomaly_preprocessor() -> ColumnTransformer:
    return create_preprocessor()


def train_isolation_forest_with_tuning(
    train_df: pd.DataFrame,
    labels: pd.Series,
) -> tuple[ColumnTransformer, IsolationForest, dict[str, Any]]:
    x_train_full = train_df[FEATURE_COLUMNS].copy()
    x_fit, x_val, y_fit, y_val = train_test_split(
        x_train_full,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    normal_fit = x_fit.loc[y_fit == "Normal", FEATURE_COLUMNS].copy()
    validation_x = x_val[FEATURE_COLUMNS].copy()
    validation_y = y_val.reset_index(drop=True)

    best_result: dict[str, Any] | None = None

    for contamination in CONTAMINATION_CANDIDATES:
        preprocessor = create_anomaly_preprocessor()
        transformed_fit = preprocessor.fit_transform(normal_fit)

        detector = IsolationForest(
            n_estimators=300,
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        detector.fit(transformed_fit)

        transformed_val = preprocessor.transform(validation_x)
        anomaly_flags = detector.predict(transformed_val)
        predicted_labels = np.where(anomaly_flags == -1, "Suspicious", "Normal")

        normal_precision = float(
            precision_score(
                validation_y,
                predicted_labels,
                labels=["Normal", "Suspicious", "Threat"],
                average=None,
                zero_division=0,
            )[0]
        )
        threat_like_recall = float((predicted_labels[validation_y != "Normal"] == "Suspicious").mean())
        score = (0.65 * normal_precision) + (0.35 * threat_like_recall)

        candidate = {
            "contamination": contamination,
            "score": score,
            "normal_precision": normal_precision,
            "threat_like_recall": threat_like_recall,
            "preprocessor": preprocessor,
            "detector": detector,
        }
        if best_result is None or candidate["score"] > best_result["score"]:
            best_result = candidate

    if best_result is None:
        raise RuntimeError("Isolation Forest tuning did not produce a candidate result.")

    metadata = {
        "selected_contamination": best_result["contamination"],
        "validation_score": best_result["score"],
        "validation_normal_precision": best_result["normal_precision"],
        "validation_threat_like_recall": best_result["threat_like_recall"],
    }
    return best_result["preprocessor"], best_result["detector"], metadata


def save_anomaly_detector(
    preprocessor: ColumnTransformer,
    detector: IsolationForest,
    metadata: dict[str, Any],
    output_path: str | Path = UNSUPERVISED_MODEL_PATH,
) -> None:
    joblib.dump(
        {
            "preprocessor": preprocessor,
            "detector": detector,
            "metadata": metadata,
            "feature_columns": FEATURE_COLUMNS,
            "categorical_features": CATEGORICAL_FEATURES,
            "numerical_features": NUMERICAL_FEATURES,
        },
        output_path,
    )


def load_anomaly_detector(output_path: str | Path = UNSUPERVISED_MODEL_PATH) -> dict[str, Any]:
    artifact_bundle = joblib.load(output_path)
    if not isinstance(artifact_bundle, dict) or "detector" not in artifact_bundle or "preprocessor" not in artifact_bundle:
        raise ValueError("Expected a dict-based anomaly detector artifact with 'preprocessor' and 'detector'.")
    return artifact_bundle


def build_runtime_hybrid_classifier(
    model_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH,
    anomaly_path: str | Path = UNSUPERVISED_MODEL_PATH,
) -> OperationalSecurityClassifier:
    supervised_artifact = load_hardened_artifact(model_path)
    anomaly_artifact = load_anomaly_detector(anomaly_path)
    return OperationalSecurityClassifier(
        supervised_pipeline=supervised_artifact["model"],
        anomaly_preprocessor=anomaly_artifact["preprocessor"],
        anomaly_detector=anomaly_artifact["detector"],
    )


def evaluate_hybrid_engine() -> dict[str, Any]:
    artifact_bundle = load_hardened_artifact()
    supervised_pipeline: Pipeline = artifact_bundle["model"]

    train_df = load_nsl_kdd_dataframe(TRAIN_DATASET_PATH)
    train_labels = prepare_labels(train_df)
    anomaly_preprocessor, anomaly_detector, anomaly_metadata = train_isolation_forest_with_tuning(train_df, train_labels)
    save_anomaly_detector(anomaly_preprocessor, anomaly_detector, anomaly_metadata)

    classifier = OperationalSecurityClassifier(
        supervised_pipeline=supervised_pipeline,
        anomaly_preprocessor=anomaly_preprocessor,
        anomaly_detector=anomaly_detector,
    )

    test_df = load_nsl_kdd_dataframe(TEST_DATASET_PATH)
    x_test = test_df[FEATURE_COLUMNS].copy()
    y_test = prepare_labels(test_df)
    y_pred = classifier.predict_hybrid(x_test)

    report = classification_report(y_test, y_pred, labels=CLASS_LABELS, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=CLASS_LABELS).tolist()
    metrics = {
        "accuracy": float(report["accuracy"]),
        "macro_f1": float(f1_score(y_test, y_pred, labels=CLASS_LABELS, average="macro", zero_division=0)),
        "classification_report": report,
        "confusion_matrix": cm,
        "thresholds": {
            "threat_threshold": THREAT_THRESHOLD,
            "suspicious_threshold": SUSPICIOUS_THRESHOLD,
        },
        "anomaly_detector": anomaly_metadata,
        "unsupervised_model_path": str(UNSUPERVISED_MODEL_PATH.resolve()),
    }

    with HYBRID_REPORT_PATH.open("w", encoding="utf-8") as handle:
        json.dump(metrics, handle, indent=2)

    return metrics


def print_results(metrics: dict[str, Any]) -> None:
    print("Accuracy:", f"{metrics['accuracy']:.4f}")
    print("Macro F1:", f"{metrics['macro_f1']:.4f}")
    for class_name in CLASS_LABELS:
        precision = metrics["classification_report"][class_name]["precision"]
        recall = metrics["classification_report"][class_name]["recall"]
        print(f"{class_name} Precision: {precision:.4f}")
        print(f"{class_name} Recall: {recall:.4f}")
    print("Confusion Matrix:", metrics["confusion_matrix"])
    print("Isolation Forest contamination:", f"{metrics['anomaly_detector']['selected_contamination']:.4f}")
    print("Isolation Forest artifact:", metrics["unsupervised_model_path"])


if __name__ == "__main__":
    result_metrics = evaluate_hybrid_engine()
    print_results(result_metrics)
