from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.pipeline import Pipeline

from phase1_train import CLASS_LABELS, FEATURE_COLUMNS, HARDENED_MODEL_ARTIFACT_PATH, TEST_DATASET_PATH, load_nsl_kdd_dataframe, prepare_labels


def load_hardened_pipeline(model_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH) -> dict[str, Any]:
    artifact_bundle = joblib.load(model_path)
    if not isinstance(artifact_bundle, dict) or "model" not in artifact_bundle:
        raise ValueError("Expected a dict-based hardened model artifact with a fitted pipeline under 'model'.")
    return artifact_bundle


def format_feature_name(raw_feature_name: str) -> str:
    cleaned = raw_feature_name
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


class OperationalAlertExplainer:
    def __init__(self, model_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH) -> None:
        artifact_bundle = load_hardened_pipeline(model_path)
        self.pipeline: Pipeline = artifact_bundle["model"]
        self.preprocessor = self.pipeline.named_steps["preprocessor"]
        self.random_forest = self.pipeline.named_steps["classifier"]
        self.class_labels = [str(label) for label in self.pipeline.classes_]
        self.encoded_feature_names = [
            format_feature_name(feature_name) for feature_name in self.preprocessor.get_feature_names_out()
        ]
        self.explainer = shap.TreeExplainer(self.random_forest)

    def _transform_single_sample(self, sample_dataframe: pd.DataFrame) -> np.ndarray:
        transformed = self.preprocessor.transform(sample_dataframe[FEATURE_COLUMNS])
        if hasattr(transformed, "toarray"):
            transformed = transformed.toarray()
        return np.asarray(transformed, dtype=np.float64)

    def _get_shap_values(self, transformed_sample: np.ndarray) -> np.ndarray:
        shap_values = self.explainer.shap_values(transformed_sample)

        if isinstance(shap_values, list):
            return np.stack([np.asarray(class_values) for class_values in shap_values], axis=-1)

        shap_array = np.asarray(shap_values)
        if shap_array.ndim == 3:
            return shap_array
        raise ValueError(f"Unexpected SHAP value shape: {shap_array.shape}")

    def explain_structured(self, sample_dataframe: pd.DataFrame) -> dict[str, Any]:
        if len(sample_dataframe) != 1:
            raise ValueError("explain_alert expects a single-row raw DataFrame sample.")

        probabilities = self.pipeline.predict_proba(sample_dataframe[FEATURE_COLUMNS])[0]
        predicted_index = int(np.argmax(probabilities))
        predicted_class = self.class_labels[predicted_index]
        confidence = float(probabilities[predicted_index])

        transformed_sample = self._transform_single_sample(sample_dataframe)
        shap_values = self._get_shap_values(transformed_sample)

        if predicted_class in {"Threat", "Suspicious"}:
            explanation_class = predicted_class
        else:
            explanation_class = "Threat" if probabilities[self.class_labels.index("Threat")] >= probabilities[self.class_labels.index("Suspicious")] else "Suspicious"
        explanation_index = self.class_labels.index(explanation_class)

        class_shap = shap_values[0, :, explanation_index]
        positive_indices = np.where(class_shap > 0)[0]
        if len(positive_indices) >= 3:
            ranked_indices = positive_indices[np.argsort(class_shap[positive_indices])[::-1][:3]]
        else:
            ranked_indices = np.argsort(np.abs(class_shap))[::-1][:3]

        top_features: list[dict[str, Any]] = []
        for rank, feature_index in enumerate(ranked_indices, start=1):
            feature_name = self.encoded_feature_names[int(feature_index)]
            impact_value = float(class_shap[int(feature_index)])
            top_features.append(
                {
                    "rank": rank,
                    "feature": feature_name,
                    "impact": impact_value,
                }
            )

        return {
            "predicted_class": predicted_class,
            "confidence_score": confidence,
            "explanation_target": explanation_class,
            "top_features": top_features,
        }

    def explain_alert(self, sample_dataframe: pd.DataFrame) -> str:
        explanation = self.explain_structured(sample_dataframe)
        top_rows = [
            f"{item['rank']}. `{item['feature']}` -> SHAP impact `{item['impact']:+.6f}`"
            for item in explanation["top_features"]
        ]

        lines = [
            "## Alert Explanation",
            "",
            f"**Predicted Class:** `{explanation['predicted_class']}`",
            f"**Confidence Score:** `{explanation['confidence_score']:.4f}`",
            f"**Explanation Target:** `{explanation['explanation_target']}`",
            "",
            "**Top 3 Driving Features**",
            *top_rows,
        ]
        return "\n".join(lines)


def run_verification() -> None:
    explainer = OperationalAlertExplainer()
    test_df = load_nsl_kdd_dataframe(TEST_DATASET_PATH)
    y_test = prepare_labels(test_df)
    x_test = test_df[FEATURE_COLUMNS].copy()

    predictions = pd.Series(explainer.pipeline.predict(x_test), index=x_test.index)
    true_positive_threats = test_df[(y_test == "Threat") & (predictions == "Threat")]
    if true_positive_threats.empty:
        raise RuntimeError("No true positive Threat samples found in KDDTest+ for explanation verification.")

    sample = true_positive_threats.iloc[[0]][FEATURE_COLUMNS].copy()
    print(explainer.explain_alert(sample))


if __name__ == "__main__":
    run_verification()
