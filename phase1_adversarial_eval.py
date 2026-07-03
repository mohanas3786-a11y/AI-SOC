from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from art.attacks.evasion import HopSkipJump
from art.estimators.classification import SklearnClassifier
from art.utils import to_categorical
from sklearn.base import BaseEstimator, ClassifierMixin

from phase1_train import (
    CATEGORICAL_FEATURES,
    CLASS_LABELS,
    MODEL_ARTIFACT_PATH,
    NUMERICAL_FEATURES,
    TEST_DATASET_PATH,
    load_nsl_kdd_dataframe,
    prepare_labels,
)


FEATURE_COLUMNS = CATEGORICAL_FEATURES + NUMERICAL_FEATURES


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
    def __init__(self, pipeline_model: Any, feature_space: EncodedFeatureSpace) -> None:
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
                max_code = max(code_map)
                min_code = min(code_map)
                rounded = np.rint(column_values).astype(int)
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


def load_artifact_bundle(model_artifact_path: str | Path) -> dict[str, Any]:
    artifact_bundle = joblib.load(model_artifact_path)
    if not isinstance(artifact_bundle, dict) or "model" not in artifact_bundle:
        raise ValueError("Expected a dict-based model artifact bundle with a fitted pipeline under 'model'.")
    return artifact_bundle


def build_feature_space(pipeline_model: Any, reference_df: pd.DataFrame) -> EncodedFeatureSpace:
    onehot = (
        pipeline_model.named_steps["preprocessor"]
        .named_transformers_["categorical"]
        .named_steps["onehot"]
    )
    categories = onehot.categories_

    category_to_code: dict[str, dict[str, int]] = {}
    code_to_category: dict[str, dict[int, str]] = {}
    for feature_name, feature_categories in zip(CATEGORICAL_FEATURES, categories):
        feature_categories_list = [str(category) for category in feature_categories.tolist()]
        category_to_code[feature_name] = {
            category: index for index, category in enumerate(feature_categories_list)
        }
        code_to_category[feature_name] = {
            index: category for index, category in enumerate(feature_categories_list)
        }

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
    adapter = AdversarialPipelineAdapter(pipeline_model=_NoOpModel(), feature_space=feature_space)
    return adapter._decode_to_dataframe(encoded_array)


class _NoOpModel:
    classes_ = np.asarray(CLASS_LABELS)


def build_attack_mask(sample_count: int, feature_space: EncodedFeatureSpace) -> np.ndarray:
    base_mask = np.array(
        [0.0 if column in feature_space.categorical_features else 1.0 for column in feature_space.feature_columns],
        dtype=np.float32,
    )
    return np.repeat(base_mask.reshape(1, -1), sample_count, axis=0)


def format_sample_comparison(
    original_df: pd.DataFrame,
    adversarial_df: pd.DataFrame,
    row_index: int,
) -> str:
    comparison_lines = ["Sample comparison (original -> adversarial):"]
    for column in FEATURE_COLUMNS:
        comparison_lines.append(f"{column}: {original_df.iloc[row_index][column]} -> {adversarial_df.iloc[row_index][column]}")
    return "\n".join(comparison_lines)


def run_adversarial_evaluation(
    model_artifact_path: str | Path = MODEL_ARTIFACT_PATH,
    test_dataset_path: str | Path = TEST_DATASET_PATH,
    sample_size: int = 100,
    max_iter: int = 10,
    max_eval: int = 200,
    init_eval: int = 50,
    init_size: int = 25,
) -> None:
    artifact_bundle = load_artifact_bundle(model_artifact_path)
    pipeline_model = artifact_bundle["model"]

    test_df = load_nsl_kdd_dataframe(test_dataset_path)
    x_test = test_df[FEATURE_COLUMNS].copy()
    y_test = prepare_labels(test_df)

    y_pred = pd.Series(pipeline_model.predict(x_test), index=x_test.index)
    threat_candidates = x_test[(y_test == "Threat") & (y_pred == "Threat")]
    if threat_candidates.empty:
        raise RuntimeError("No correctly classified Threat samples were found in KDDTest+.")

    selected_count = min(sample_size, len(threat_candidates))
    selected_x = threat_candidates.sample(n=selected_count, random_state=42)
    selected_y = y_test.loc[selected_x.index]

    feature_space = build_feature_space(pipeline_model, x_test)
    encoded_x = encode_features(selected_x, feature_space)
    attack_mask = build_attack_mask(selected_count, feature_space)

    wrapped_model = AdversarialPipelineAdapter(pipeline_model=pipeline_model, feature_space=feature_space)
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

    # Enforce immutable categorical features after the attack.
    categorical_indices = [FEATURE_COLUMNS.index(column) for column in CATEGORICAL_FEATURES]
    adversarial_x[:, categorical_indices] = encoded_x[:, categorical_indices]

    adversarial_df = decode_features(adversarial_x, feature_space)
    adversarial_predictions = pd.Series(pipeline_model.predict(adversarial_df), index=selected_x.index)
    flipped_to_normal = adversarial_predictions.eq("Normal")
    attack_success_rate = float(flipped_to_normal.mean() * 100.0)

    print(f"Evaluated {selected_count} correctly classified Threat samples from KDDTest+.")
    print(f"Attack Success Rate (Threat -> Normal): {attack_success_rate:.2f}%")

    if flipped_to_normal.any():
        sample_row = int(np.flatnonzero(flipped_to_normal.to_numpy())[0])
    else:
        sample_row = 0
    print(format_sample_comparison(selected_x.reset_index(drop=True), adversarial_df.reset_index(drop=True), sample_row))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Adversarial robustness benchmark for the Phase 1 NSL-KDD model.")
    parser.add_argument("--model-path", default=str(MODEL_ARTIFACT_PATH), help="Path to the fitted Phase 1 model bundle.")
    parser.add_argument("--test-path", default=str(TEST_DATASET_PATH), help="Path to KDDTest+.")
    parser.add_argument("--sample-size", type=int, default=100, help="Number of correctly classified Threat samples to attack.")
    parser.add_argument("--max-iter", type=int, default=10, help="HopSkipJump max iterations.")
    parser.add_argument("--max-eval", type=int, default=200, help="HopSkipJump max evaluations per iteration.")
    parser.add_argument("--init-eval", type=int, default=50, help="HopSkipJump initial evaluations.")
    parser.add_argument("--init-size", type=int, default=25, help="HopSkipJump initial search size.")
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_args()
    run_adversarial_evaluation(
        model_artifact_path=arguments.model_path,
        test_dataset_path=arguments.test_path,
        sample_size=arguments.sample_size,
        max_iter=arguments.max_iter,
        max_eval=arguments.max_eval,
        init_eval=arguments.init_eval,
        init_size=arguments.init_size,
    )
