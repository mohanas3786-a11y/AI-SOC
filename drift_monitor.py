from __future__ import annotations

from pathlib import Path

from scipy.stats import ks_2samp

from data_utils import TRAIN_DATASET_PATH, TEST_DATASET_PATH, load_nsl_kdd_dataframe


MONITORED_FEATURES = [
    "src_bytes",
    "dst_bytes",
    "count",
    "srv_count",
    "same_srv_rate",
    "diff_srv_rate",
]
DEFAULT_ALPHA = 0.05
DRIFT_ALERT_RATIO = 0.30


def check_feature_drift(reference, current, alpha: float = DEFAULT_ALPHA):
    results = []
    drifted_count = 0

    for feature_name in MONITORED_FEATURES:
        statistic, p_value = ks_2samp(reference[feature_name], current[feature_name], method="auto")
        drift_status = "DRIFTED" if p_value < alpha else "STABLE"
        if drift_status == "DRIFTED":
            drifted_count += 1

        results.append(
            {
                "feature": feature_name,
                "ks_statistic": float(statistic),
                "p_value": float(p_value),
                "status": drift_status,
            }
        )

    drift_ratio = drifted_count / len(MONITORED_FEATURES)
    dataset_status = (
        "[ACTION REQUIRED: DETECTED DRIFT - SCHEDULE PIPELINE RETRAIN]"
        if drift_ratio > DRIFT_ALERT_RATIO
        else "[SAFE]"
    )
    return results, drift_ratio, dataset_status


def format_markdown_report(results, drift_ratio: float, dataset_status: str) -> str:
    lines = [
        "## Drift Monitoring Report",
        "",
        "| Feature | K-S Statistic | p-value | Drift Status |",
        "| --- | --- | --- | --- |",
    ]
    for result in results:
        lines.append(
            "| "
            f"{result['feature']} | "
            f"{result['ks_statistic']:.6f} | "
            f"{result['p_value']:.6e} | "
            f"{result['status']} |"
        )

    lines.extend(
        [
            "",
            f"**Drifted Feature Ratio:** `{drift_ratio:.2%}`",
            f"**Operational Alert Status:** {dataset_status}",
        ]
    )
    return "\n".join(lines)


def main(
    reference_dataset_path: str | Path = TRAIN_DATASET_PATH,
    production_batch_path: str | Path = TEST_DATASET_PATH,
    alpha: float = DEFAULT_ALPHA,
) -> None:
    reference_dataset = load_nsl_kdd_dataframe(reference_dataset_path)
    production_batch = load_nsl_kdd_dataframe(production_batch_path)
    results, drift_ratio, dataset_status = check_feature_drift(reference_dataset, production_batch, alpha=alpha)
    print(format_markdown_report(results, drift_ratio, dataset_status))


if __name__ == "__main__":
    main()
