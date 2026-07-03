from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from pathlib import Path
from time import perf_counter, sleep
from typing import Any

import pandas as pd

from data_utils import FEATURE_COLUMNS, TEST_DATASET_PATH, load_nsl_kdd_dataframe
from hybrid_engine import UNSUPERVISED_MODEL_PATH, build_runtime_hybrid_classifier


AUDIT_LOG_PATH = Path("production_gateway_audit.log")
SIMULATION_PACKET_COUNT = 500
SIMULATED_DELAY_PACKET_COUNT = 10
_GATEWAY_EXECUTOR = ThreadPoolExecutor(max_workers=16, thread_name_prefix="ml-gateway")
_RUNTIME_CLASSIFIER = None


def get_runtime_classifier():
    global _RUNTIME_CLASSIFIER
    if _RUNTIME_CLASSIFIER is None:
        _RUNTIME_CLASSIFIER = build_runtime_hybrid_classifier(anomaly_path=UNSUPERVISED_MODEL_PATH)
    return _RUNTIME_CLASSIFIER


def _hybrid_predict(packet_dataframe: pd.DataFrame) -> str:
    simulate_delay_ms = float(packet_dataframe.get("simulate_delay_ms", pd.Series([0.0])).iloc[0])
    if simulate_delay_ms > 0:
        sleep(simulate_delay_ms / 1000.0)

    classifier = get_runtime_classifier()
    packet_features = packet_dataframe[FEATURE_COLUMNS].copy()
    prediction = classifier.predict_hybrid(packet_features)
    return str(prediction[0])


def log_latency_warning(packet_dataframe: pd.DataFrame, elapsed_ms: float | None = None) -> None:
    message = "[WARN] ML LATENCY CAP EXCEEDED. ROUTED TO DETERMINISTIC RULES ENGINE."
    if elapsed_ms is not None:
        message += f" elapsed_ms={elapsed_ms:.3f}"
    message += "\n"
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(message)


def fallback_rules_engine(packet_dataframe: pd.DataFrame) -> str:
    row = packet_dataframe.iloc[0]
    num_failed_logins = float(row.get("num_failed_logins", 0))
    logged_in = float(row.get("logged_in", 0))
    count = float(row.get("count", 0))
    srv_count = float(row.get("srv_count", 0))
    serror_rate = float(row.get("serror_rate", 0))

    if num_failed_logins > 3:
        return "Threat"
    if logged_in == 0 and count > 150 and srv_count > 75:
        return "Threat"
    if logged_in == 0 and (count > 75 or serror_rate > 0.7):
        return "Suspicious"
    return "Normal"


def process_packet_safe(packet_dataframe: pd.DataFrame, latency_cap_ms: float = 15.0) -> str:
    start_time = perf_counter()
    future = _GATEWAY_EXECUTOR.submit(_hybrid_predict, packet_dataframe.copy())

    try:
        prediction = future.result(timeout=latency_cap_ms / 1000.0)
        elapsed_ms = (perf_counter() - start_time) * 1000.0
        if elapsed_ms > latency_cap_ms:
            raise TimeoutError("Hybrid inference exceeded latency cap after completion.")
        return prediction
    except (FuturesTimeoutError, TimeoutError):
        elapsed_ms = (perf_counter() - start_time) * 1000.0
        log_latency_warning(packet_dataframe, elapsed_ms)
        return fallback_rules_engine(packet_dataframe)
    except Exception:
        elapsed_ms = (perf_counter() - start_time) * 1000.0
        log_latency_warning(packet_dataframe, elapsed_ms)
        return fallback_rules_engine(packet_dataframe)


def run_gateway_simulation(packet_count: int = SIMULATION_PACKET_COUNT, latency_cap_ms: float = 15.0) -> None:
    source_df = load_nsl_kdd_dataframe(TEST_DATASET_PATH)
    sample_df = source_df.sample(n=packet_count, random_state=42, replace=False).reset_index(drop=True)
    sample_df["simulate_delay_ms"] = 0.0

    delayed_indices = sample_df.sample(n=SIMULATED_DELAY_PACKET_COUNT, random_state=7).index
    sample_df.loc[delayed_indices, "simulate_delay_ms"] = 50.0

    predictions: list[str] = []
    fallback_count = 0
    for index in range(len(sample_df)):
        packet_df = sample_df.iloc[[index]].copy()
        prediction = process_packet_safe(packet_df, latency_cap_ms=latency_cap_ms)
        predictions.append(prediction)
        if float(packet_df["simulate_delay_ms"].iloc[0]) > 0:
            fallback_count += 1

    print("## Production Gateway Simulation")
    print()
    print(f"Packets processed: `{packet_count}`")
    print(f"Injected delayed packets: `{SIMULATED_DELAY_PACKET_COUNT}`")
    print(f"Latency cap: `{latency_cap_ms:.1f} ms`")
    print(f"Expected circuit-breaker trips: `{fallback_count}`")
    print(f"Audit log: `{AUDIT_LOG_PATH.resolve()}`")
    print()
    print("Sample routed predictions:")
    for index, prediction in enumerate(predictions[:10], start=1):
        print(f"{index}. `{prediction}`")


if __name__ == "__main__":
    run_gateway_simulation()
