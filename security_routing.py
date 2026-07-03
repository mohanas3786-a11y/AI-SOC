from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, precision_score, recall_score

from phase1_train import (
    CLASS_LABELS,
    FEATURE_COLUMNS,
    HARDENED_MODEL_ARTIFACT_PATH,
    TEST_DATASET_PATH,
    load_nsl_kdd_dataframe,
    prepare_labels,
)


DEFAULT_SUSPICIOUS_THRESHOLD = 0.30
THREAT_THRESHOLD_VALUES = [round(value, 2) for value in np.arange(0.05, 0.55, 0.05)]


def load_hardened_model(model_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH) -> dict[str, Any]:
    artifact_bundle = joblib.load(model_path)
    if not isinstance(artifact_bundle, dict) or "model" not in artifact_bundle:
        raise ValueError("Expected a dict-based model artifact with a fitted pipeline under 'model'.")
    return artifact_bundle


def custom_predict(
    probabilities: np.ndarray,
    class_labels: list[str],
    threat_threshold: float,
    suspicious_threshold: float,
) -> np.ndarray:
    label_to_index = {label: index for index, label in enumerate(class_labels)}
    threat_index = label_to_index["Threat"]
    suspicious_index = label_to_index["Suspicious"]

    predictions: list[str] = []
    for row in probabilities:
        if float(row[threat_index]) >= threat_threshold:
            predictions.append("Threat")
        elif float(row[suspicious_index]) >= suspicious_threshold:
            predictions.append("Suspicious")
        else:
            predictions.append("Normal")
    return np.asarray(predictions, dtype=object)


def evaluate_thresholds(
    probabilities: np.ndarray,
    y_true: pd.Series,
    class_labels: list[str],
    suspicious_threshold: float = DEFAULT_SUSPICIOUS_THRESHOLD,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    results: list[dict[str, Any]] = []
    optimal_result: dict[str, Any] | None = None

    for threat_threshold in THREAT_THRESHOLD_VALUES:
        y_pred = custom_predict(
            probabilities=probabilities,
            class_labels=class_labels,
            threat_threshold=threat_threshold,
            suspicious_threshold=suspicious_threshold,
        )
        threat_recall = float(
            recall_score(y_true, y_pred, labels=class_labels, average=None, zero_division=0)[class_labels.index("Threat")]
        )
        threat_precision = float(
            precision_score(y_true, y_pred, labels=class_labels, average=None, zero_division=0)[class_labels.index("Threat")]
        )
        normal_precision = float(
            precision_score(y_true, y_pred, labels=class_labels, average=None, zero_division=0)[class_labels.index("Normal")]
        )
        cm = confusion_matrix(y_true, y_pred, labels=class_labels)
        false_negatives = int(cm[class_labels.index("Threat"), class_labels.index("Normal")])

        result = {
            "threat_threshold": threat_threshold,
            "suspicious_threshold": suspicious_threshold,
            "threat_recall": threat_recall,
            "threat_precision": threat_precision,
            "normal_precision": normal_precision,
            "false_negatives": false_negatives,
            "confusion_matrix": cm.tolist(),
        }
        results.append(result)

        if threat_recall >= 0.90:
            if optimal_result is None:
                optimal_result = result
            elif normal_precision > optimal_result["normal_precision"]:
                optimal_result = result
            elif (
                normal_precision == optimal_result["normal_precision"]
                and threat_precision > optimal_result["threat_precision"]
            ):
                optimal_result = result

    return results, optimal_result


def format_markdown_table(results: list[dict[str, Any]]) -> str:
    lines = [
        "| Threat Threshold | Threat Recall | Threat Precision | Normal Precision | Threat->Normal False Negatives |",
        "| --- | --- | --- | --- | --- |",
    ]
    for result in results:
        lines.append(
            "| "
            f"{result['threat_threshold']:.2f} | "
            f"{result['threat_recall']:.4f} | "
            f"{result['threat_precision']:.4f} | "
            f"{result['normal_precision']:.4f} | "
            f"{result['false_negatives']} |"
        )
    return "\n".join(lines)


def main() -> None:
    artifact_bundle = load_hardened_model()
    pipeline_model = artifact_bundle["model"]
    class_labels = list(artifact_bundle.get("class_labels", CLASS_LABELS))

    test_df = load_nsl_kdd_dataframe(TEST_DATASET_PATH)
    x_test = test_df[FEATURE_COLUMNS].copy()
    y_test = prepare_labels(test_df)

    probabilities = pipeline_model.predict_proba(x_test)
    results, optimal_result = evaluate_thresholds(
        probabilities=probabilities,
        y_true=y_test,
        class_labels=class_labels,
        suspicious_threshold=DEFAULT_SUSPICIOUS_THRESHOLD,
    )

    print("## Operational Threshold Sweep")
    print()
    print(format_markdown_table(results))
    print()

    if optimal_result is None:
        print("Optimal Security Threshold: No tested threshold crossed 90% Threat Recall.")
        best_recall_result = max(results, key=lambda item: item["threat_recall"])
        print(
            "Best observed recall in this sweep: "
            f"Threat threshold {best_recall_result['threat_threshold']:.2f}, "
            f"Threat Recall {best_recall_result['threat_recall']:.4f}, "
            f"Normal Precision {best_recall_result['normal_precision']:.4f}."
        )
        selected_result = best_recall_result
    else:
        print(
            "Optimal Security Threshold: "
            f"Threat threshold {optimal_result['threat_threshold']:.2f}, "
            f"Suspicious threshold {optimal_result['suspicious_threshold']:.2f}, "
            f"Threat Recall {optimal_result['threat_recall']:.4f}, "
            f"Normal Precision {optimal_result['normal_precision']:.4f}."
        )
        selected_result = optimal_result

    print()
    print("Updated Confusion Matrix")
    print(selected_result["confusion_matrix"])


if __name__ == "__main__":
    main()
