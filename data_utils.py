from __future__ import annotations

from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


DATASET_BASE_PATH = Path(r"C:\Users\Lenovo\.cache\kagglehub\datasets\hassan06\nslkdd\versions\1")
TRAIN_DATASET_PATH = DATASET_BASE_PATH / "KDDTrain+.txt"
TEST_DATASET_PATH = DATASET_BASE_PATH / "KDDTest+.txt"
CLASS_LABELS = ["Normal", "Suspicious", "Threat"]
NSL_KDD_COLUMNS = [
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
CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
NUMERICAL_FEATURES = [
    "duration",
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
    "same_srv_rate",
    "diff_srv_rate",
]
FEATURE_COLUMNS = CATEGORICAL_FEATURES + NUMERICAL_FEATURES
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
    "apache2": "Threat",
    "mailbomb": "Threat",
    "processtable": "Threat",
    "udpstorm": "Threat",
    "worm": "Threat",
    "mscan": "Suspicious",
    "saint": "Suspicious",
    "snmpgetattack": "Threat",
    "snmpguess": "Threat",
    "xlock": "Threat",
    "xsnoop": "Threat",
    "sendmail": "Threat",
    "named": "Threat",
    "httptunnel": "Threat",
    "ps": "Threat",
    "sqlattack": "Threat",
    "xterm": "Threat",
}


def load_nsl_kdd_dataframe(dataset_path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(dataset_path, names=NSL_KDD_COLUMNS)
    df.columns = [column.strip().lower() for column in df.columns]

    object_columns = df.select_dtypes(include=["object", "string"]).columns
    for column in object_columns:
        df[column] = df[column].astype(str).str.strip()

    numeric_columns = [column for column in df.columns if column not in {"protocol_type", "service", "flag", "label"}]
    df[numeric_columns] = df[numeric_columns].apply(pd.to_numeric, errors="coerce")
    df[numeric_columns] = df[numeric_columns].replace([float("inf"), float("-inf")], pd.NA)
    return df.drop_duplicates().dropna().reset_index(drop=True)


def prepare_labels(df: pd.DataFrame) -> pd.Series:
    return df["label"].str.lower().str.rstrip(".").map(ATTACK_CATEGORY_MAP).fillna("Threat")


def create_preprocessor() -> ColumnTransformer:
    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore")),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipeline, NUMERICAL_FEATURES),
            ("categorical", categorical_pipeline, CATEGORICAL_FEATURES),
        ]
    )
