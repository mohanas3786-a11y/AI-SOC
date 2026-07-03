from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import ConfusionMatrixDisplay, classification_report, confusion_matrix, f1_score
from sklearn.pipeline import Pipeline

from data_utils import (
    ATTACK_CATEGORY_MAP,
    CATEGORICAL_FEATURES,
    CLASS_LABELS,
    FEATURE_COLUMNS,
    NSL_KDD_COLUMNS,
    NUMERICAL_FEATURES,
    TEST_DATASET_PATH,
    TRAIN_DATASET_PATH,
    create_preprocessor,
    load_nsl_kdd_dataframe,
    prepare_labels,
)


matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


MODEL_ARTIFACT_PATH = Path("phase1_nsl_kdd_full_rf.joblib")
HARDENED_MODEL_ARTIFACT_PATH = Path("hardened_phase1_model.joblib")
CONFUSION_MATRIX_PATH = Path("phase1_confusion_matrix.png")
TRAINING_REPORT_PATH = Path("phase1_training_report.json")
@dataclass
class EncodedFeatureSpace:
    feature_columns: list[str]
    categorical_features: list[str]
    numerical_features: list[str]
    category_to_code: dict[str, dict[str, int]]
    code_to_category: dict[str, dict[int, str]]
    clip_min: np.ndarray
    clip_max: np.ndarray


class AdversarialPipelineAdapter(BaseEstimator, ClassifierMixin):
    def __init__(self, pipeline_model: Pipeline, feature_space: EncodedFeatureSpace) -> None:
        self.pipeline_model = pipeline_model
        self.feature_space = feature_space
        self.classes_ = np.asarray(pipeline_model.classes_)
        self.n_features_in_ = len(feature_space.feature_columns)

    def fit(self, x: np.ndarray, y: np.ndarray) -> "AdversarialPipelineAdapter":
        return self

    def _decode_to_dataframe(self, x: np.ndarray) -> pd.DataFrame:
        x_array = np.asarray(x, dtype=np.float64)
        if x_array.ndim == 1:
            x_array = x_array.reshape(1, -1)

        decoded: dict[str, list[Any]] = {}
        for index, column in enumerate(self.feature_space.feature_columns):
            column_values = x_array[:, index]
            if column in self.feature_space.categorical_features:
                code_map = self.feature_space.code_to_category[column]
                rounded = np.rint(column_values).astype(int)
                min_code = min(code_map)
                max_code = max(code_map)
                clipped = np.clip(rounded, min_code, max_code)
                decoded[column] = [code_map[int(code)] for code in clipped]
            else:
                decoded[column] = column_values.tolist()

        return pd.DataFrame(decoded, columns=self.feature_space.feature_columns)

    def predict(self, x: np.ndarray) -> np.ndarray:
        decoded_df = self._decode_to_dataframe(x)
        return self.pipeline_model.predict(decoded_df)

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        decoded_df = self._decode_to_dataframe(x)
        return self.pipeline_model.predict_proba(decoded_df)


AdversarialPipelineAdapter.__module__ = "sklearn.art_adapter"

def create_model_pipeline() -> Pipeline:
    return Pipeline(
        steps=[
            ("preprocessor", create_preprocessor()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=300,
                    max_depth=22,
                    random_state=42,
                    class_weight="balanced",
                    n_jobs=-1,
                ),
            ),
        ]
    )


def build_feature_space(pipeline_model: Pipeline, reference_df: pd.DataFrame) -> EncodedFeatureSpace:
    onehot = (
        pipeline_model.named_steps["preprocessor"]
        .named_transformers_["categorical"]
        .named_steps["onehot"]
    )
    categories = onehot.categories_

    category_to_code: dict[str, dict[str, int]] = {}
    code_to_category: dict[str, dict[int, str]] = {}
    for feature_name, feature_categories in zip(CATEGORICAL_FEATURES, categories):
        values = [str(category) for category in feature_categories.tolist()]
        category_to_code[feature_name] = {value: index for index, value in enumerate(values)}
        code_to_category[feature_name] = {index: value for index, value in enumerate(values)}

    clip_min: list[float] = []
    clip_max: list[float] = []
    for column in FEATURE_COLUMNS:
        if column in CATEGORICAL_FEATURES:
            clip_min.append(0.0)
            clip_max.append(float(len(category_to_code[column]) - 1))
        else:
            min_value = float(reference_df[column].min())
            max_value = float(reference_df[column].max())
            if min_value >= max_value:
                max_value = min_value + 1e-6
            clip_min.append(min_value)
            clip_max.append(max_value)

    return EncodedFeatureSpace(
        feature_columns=FEATURE_COLUMNS,
        categorical_features=CATEGORICAL_FEATURES,
        numerical_features=NUMERICAL_FEATURES,
        category_to_code=category_to_code,
        code_to_category=code_to_category,
        clip_min=np.asarray(clip_min, dtype=np.float32),
        clip_max=np.asarray(clip_max, dtype=np.float32),
    )


def encode_features(df: pd.DataFrame, feature_space: EncodedFeatureSpace) -> np.ndarray:
    encoded_columns: list[np.ndarray] = []
    for column in feature_space.feature_columns:
        if column in feature_space.categorical_features:
            mapping = feature_space.category_to_code[column]
            encoded = df[column].astype(str).map(mapping)
            if encoded.isna().any():
                missing_values = df.loc[encoded.isna(), column].astype(str).unique().tolist()
                raise ValueError(f"Unmapped categorical values for {column}: {missing_values}")
            encoded_columns.append(encoded.to_numpy(dtype=np.float32))
        else:
            encoded_columns.append(df[column].to_numpy(dtype=np.float32))
    return np.column_stack(encoded_columns).astype(np.float32)


def decode_features(encoded_array: np.ndarray, feature_space: EncodedFeatureSpace) -> pd.DataFrame:
    adapter = AdversarialPipelineAdapter(_NoOpPipeline(), feature_space)
    return adapter._decode_to_dataframe(encoded_array)


class _NoOpPipeline:
    classes_ = np.asarray(CLASS_LABELS)


def build_attack_mask(sample_count: int, feature_space: EncodedFeatureSpace) -> np.ndarray:
    base_mask = np.array(
        [0.0 if column in feature_space.categorical_features else 1.0 for column in feature_space.feature_columns],
        dtype=np.float32,
    )
    return np.repeat(base_mask.reshape(1, -1), sample_count, axis=0)


def generate_adversarial_training_samples(
    fitted_pipeline: Pipeline,
    x_train: pd.DataFrame,
    y_train: pd.Series,
    adversarial_fraction: float = 0.10,
    max_adversarial_samples: int = 32,
    max_iter: int = 1,
    max_eval: int = 12,
    init_eval: int = 8,
    init_size: int = 5,
) -> tuple[pd.DataFrame, pd.Series, dict[str, Any]]:
    from art.attacks.evasion import HopSkipJump
    from art.estimators.classification import SklearnClassifier
    from art.utils import to_categorical

    malicious_mask = y_train.isin(["Threat", "Suspicious"])
    malicious_x = x_train.loc[malicious_mask].copy()
    malicious_y = y_train.loc[malicious_mask].copy()
    if malicious_x.empty:
        raise RuntimeError("No malicious training samples were found for adversarial augmentation.")

    requested_samples = max(1, int(np.ceil(len(malicious_x) * adversarial_fraction)))
    selected_count = min(requested_samples, max_adversarial_samples, len(malicious_x))
    selected_x = malicious_x.sample(n=selected_count, random_state=42)
    selected_y = malicious_y.loc[selected_x.index].reset_index(drop=True)

    feature_space = build_feature_space(fitted_pipeline, x_train)
    encoded_x = encode_features(selected_x.reset_index(drop=True), feature_space)
    attack_mask = build_attack_mask(selected_count, feature_space)

    wrapped_model = AdversarialPipelineAdapter(fitted_pipeline, feature_space)
    art_classifier = SklearnClassifier(
        model=wrapped_model,
        clip_values=(feature_space.clip_min, feature_space.clip_max),
    )

    target_index = CLASS_LABELS.index("Normal")
    y_target = to_categorical(
        np.full(selected_count, target_index, dtype=np.int64),
        nb_classes=len(CLASS_LABELS),
    )

    attack = HopSkipJump(
        classifier=art_classifier,
        targeted=True,
        max_iter=max_iter,
        max_eval=max_eval,
        init_eval=init_eval,
        init_size=init_size,
        verbose=True,
    )
    adversarial_x = attack.generate(x=encoded_x, y=y_target, mask=attack_mask)

    categorical_indices = [FEATURE_COLUMNS.index(column) for column in CATEGORICAL_FEATURES]
    adversarial_x[:, categorical_indices] = encoded_x[:, categorical_indices]

    adversarial_df = decode_features(adversarial_x, feature_space)
    adversarial_df = adversarial_df[FEATURE_COLUMNS].copy()
    return adversarial_df, selected_y, {
        "malicious_pool": int(len(malicious_x)),
        "requested_fraction": adversarial_fraction,
        "requested_samples": requested_samples,
        "generated_samples": selected_count,
        "max_adversarial_samples": max_adversarial_samples,
        "attack_params": {
            "max_iter": max_iter,
            "max_eval": max_eval,
            "init_eval": init_eval,
            "init_size": init_size,
            "target_label": "Normal",
        },
    }


def export_confusion_matrix(y_true: pd.Series, y_pred: pd.Series, output_path: str | Path) -> list[list[int]]:
    cm = confusion_matrix(y_true, y_pred, labels=CLASS_LABELS)
    display = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=CLASS_LABELS)
    fig, ax = plt.subplots(figsize=(7, 5))
    display.plot(ax=ax, cmap="Blues", colorbar=False, values_format="d")
    ax.set_title("Hardened Phase 1 NSL-KDD Confusion Matrix")
    fig.tight_layout()
    fig.savefig(output_path, dpi=180)
    plt.close(fig)
    return cm.tolist()


def save_model_artifact(
    model_pipeline: Pipeline,
    model_output_path: str | Path,
    *,
    adversarial_training: dict[str, Any] | None = None,
) -> None:
    joblib.dump(
        {
            "model": model_pipeline,
            "feature_columns": FEATURE_COLUMNS,
            "class_labels": CLASS_LABELS,
            "categorical_features": CATEGORICAL_FEATURES,
            "numerical_features": NUMERICAL_FEATURES,
            "adversarial_training": adversarial_training or {},
        },
        model_output_path,
    )


def train_phase1_overhauled_model(
    train_dataset_path: str | Path = TRAIN_DATASET_PATH,
    test_dataset_path: str | Path = TEST_DATASET_PATH,
    model_output_path: str | Path = HARDENED_MODEL_ARTIFACT_PATH,
    confusion_matrix_output_path: str | Path = CONFUSION_MATRIX_PATH,
    training_report_output_path: str | Path = TRAINING_REPORT_PATH,
) -> tuple[Pipeline, dict[str, Any]]:
    train_df = load_nsl_kdd_dataframe(train_dataset_path)
    test_df = load_nsl_kdd_dataframe(test_dataset_path)

    x_train = train_df[FEATURE_COLUMNS].copy()
    y_train = prepare_labels(train_df)
    x_test = test_df[FEATURE_COLUMNS].copy()
    y_test = prepare_labels(test_df)

    baseline_pipeline = create_model_pipeline()
    baseline_pipeline.fit(x_train, y_train)

    adversarial_x, adversarial_y, adversarial_summary = generate_adversarial_training_samples(
        fitted_pipeline=baseline_pipeline,
        x_train=x_train,
        y_train=y_train,
    )

    augmented_x_train = pd.concat([x_train.reset_index(drop=True), adversarial_x.reset_index(drop=True)], ignore_index=True)
    augmented_y_train = pd.concat([y_train.reset_index(drop=True), adversarial_y.reset_index(drop=True)], ignore_index=True)

    hardened_pipeline = create_model_pipeline()
    hardened_pipeline.fit(augmented_x_train, augmented_y_train)
    y_pred = hardened_pipeline.predict(x_test)

    report = classification_report(y_test, y_pred, labels=CLASS_LABELS, output_dict=True, zero_division=0)
    confusion = export_confusion_matrix(y_test, y_pred, confusion_matrix_output_path)
    metrics = {
        "accuracy": float(report["accuracy"]),
        "macro_f1": float(f1_score(y_test, y_pred, labels=CLASS_LABELS, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_test, y_pred, labels=CLASS_LABELS, average="weighted", zero_division=0)),
        "classification_report": report,
        "confusion_matrix": confusion,
        "feature_columns": FEATURE_COLUMNS,
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "augmented_train_rows": int(len(augmented_x_train)),
        "model_params": {
            "n_estimators": 300,
            "max_depth": 22,
            "random_state": 42,
            "class_weight": "balanced",
        },
        "adversarial_training": adversarial_summary,
        "confusion_matrix_path": str(Path(confusion_matrix_output_path).resolve()),
        "model_output_path": str(Path(model_output_path).resolve()),
    }

    with Path(training_report_output_path).open("w", encoding="utf-8") as handle:
        json.dump(metrics, handle, indent=2)

    save_model_artifact(hardened_pipeline, model_output_path, adversarial_training=adversarial_summary)
    return hardened_pipeline, metrics


if __name__ == "__main__":
    _, metrics = train_phase1_overhauled_model()
    print("Accuracy:", f"{metrics['accuracy']:.4f}")
    print("Macro F1:", f"{metrics['macro_f1']:.4f}")
    print("Weighted F1:", f"{metrics['weighted_f1']:.4f}")
    for class_name in CLASS_LABELS:
        precision = metrics["classification_report"][class_name]["precision"]
        recall = metrics["classification_report"][class_name]["recall"]
        print(f"{class_name} Precision: {precision:.4f}")
        print(f"{class_name} Recall: {recall:.4f}")
    print("Hardened model:", metrics["model_output_path"])
