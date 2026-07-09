from __future__ import annotations

import logging
import time
import threading
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.database import SessionLocal
from app.models import Incident
from app.core.analyzer import (
    NSL_KDD_ALL_FEATURES,
    NSL_KDD_NUMERIC_FEATURES,
    NSL_KDD_CATEGORICAL_FEATURES,
    _build_dataframe,
    _HARDENED_MODEL_PATH,
)

logger = logging.getLogger(__name__)

_retrain_lock = threading.Lock()


def _build_label(disposition: str | None) -> str:
    if disposition and disposition in ("Threat", "Suspicious", "Normal"):
        return disposition
    return "Normal"


def _extract_features(incident: Incident) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for f in NSL_KDD_NUMERIC_FEATURES:
        row[f] = 0.0
    for f in NSL_KDD_CATEGORICAL_FEATURES:
        row[f] = ""
    row["protocol_type"] = "tcp"
    row["service"] = "http"
    row["flag"] = "SF"
    return row


def retrain_model() -> dict[str, Any]:
    if not _retrain_lock.acquire(blocking=False):
        return {"status": "error", "message": "A retraining operation is already in progress"}

    try:
        start = time.perf_counter()
        db = SessionLocal()
        try:
            incidents = db.query(Incident).all()
        finally:
            db.close()

        if not incidents:
            return {"status": "error", "message": "No incidents found in database to train on"}

        df_list: list[pd.DataFrame] = []
        labels: list[str] = []
        for inc in incidents:
            row = _extract_features(inc)
            df = _build_dataframe(row)
            df_list.append(df)
            labels.append(_build_label(inc.disposition))

        X = pd.concat(df_list, ignore_index=True)
        y = np.array(labels)

        numeric_transformer = Pipeline(steps=[
            ("scaler", StandardScaler()),
        ])
        categorical_transformer = Pipeline(steps=[
            ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ])
        preprocessor = ColumnTransformer(
            transformers=[
                ("numeric", numeric_transformer, NSL_KDD_NUMERIC_FEATURES),
                ("categorical", categorical_transformer, NSL_KDD_CATEGORICAL_FEATURES),
            ],
        )

        pipeline = Pipeline(steps=[
            ("preprocessor", preprocessor),
            ("classifier", RandomForestClassifier(
                n_estimators=200,
                max_depth=20,
                random_state=42,
                class_weight="balanced",
                n_jobs=-1,
            )),
        ])

        pipeline.fit(X[NSL_KDD_ALL_FEATURES], y)

        y_pred = pipeline.predict(X[NSL_KDD_ALL_FEATURES])
        accuracy = float(np.mean(y_pred == y))

        rf: RandomForestClassifier = pipeline.named_steps["classifier"]
        preproc = pipeline.named_steps["preprocessor"]
        try:
            encoded_names = preproc.get_feature_names_out()
            importances = rf.feature_importances_
            feature_importance: dict[str, float] = {}
            for i, name in enumerate(encoded_names):
                feature_importance[str(name)] = round(float(importances[i]), 6)
        except Exception:
            feature_importance = {}

        bundle = {"model": pipeline}
        _HARDENED_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(bundle, _HARDENED_MODEL_PATH)

        try:
            import app.core.analyzer as analyzer_mod
            import shap
            (
                analyzer_mod._PIPELINE,
                analyzer_mod._RF,
                analyzer_mod._PREPROCESSOR,
                analyzer_mod._ANOMALY_DETECTOR,
                analyzer_mod._ANOMALY_PREPROC,
            ) = analyzer_mod._load_models()
            analyzer_mod._ENCODED_FEATURE_NAMES = [
                analyzer_mod._format_feature_name(n)
                for n in analyzer_mod._PREPROCESSOR.get_feature_names_out()
            ]
            analyzer_mod._TREE_EXPLAINER = shap.TreeExplainer(analyzer_mod._RF)
        except Exception:
            logger.exception("Failed to hot-reload model globals — restart required")

        elapsed = time.perf_counter() - start
        logger.info("Retraining complete — accuracy=%.4f samples=%d time=%.2fs", accuracy, len(y), elapsed)

        return {
            "status": "success",
            "accuracy": round(accuracy, 4),
            "samples": len(y),
            "training_time_seconds": round(elapsed, 2),
            "feature_importance": feature_importance,
            "message": f"Model retrained on {len(y)} samples with accuracy {accuracy:.4f}",
        }

    except Exception:
        logger.exception("Retraining failed")
        return {"status": "error", "message": "Retraining failed — see server logs for details"}
    finally:
        _retrain_lock.release()
