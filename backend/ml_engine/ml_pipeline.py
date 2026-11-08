import os
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib

from backend.data_pipeline.kaggle_parsers import CSV_PATH, FEATURE_COLUMNS, classify_label

MODEL_DIR = "data/models"
PER_CLASS_SAMPLE = 5_000  # max flows per attack type, so rare attacks are kept


def load_balanced_sample() -> pd.DataFrame:
    """Read the full CSV and sample up to PER_CLASS_SAMPLE rows per attack type."""
    df = pd.read_csv(CSV_PATH, low_memory=False)
    df["source_row"] = range(len(df))

    pieces = []
    for label, group in df.groupby("Attack Type"):
        n = min(len(group), PER_CLASS_SAMPLE)
        pieces.append(group.sample(n=n, random_state=42))
    sample = pd.concat(pieces, ignore_index=True)
    sample = sample.sample(frac=1, random_state=42).reset_index(drop=True)

    features = sample[[c for c in FEATURE_COLUMNS if c in sample.columns]].copy()
    features = features.replace([np.inf, -np.inf], np.nan).fillna(0)
    features = features.astype(float)

    out = features.copy()
    out["source_row"] = sample["source_row"].values
    out["label"] = sample["Attack Type"].astype(str).str.strip()
    out["category"] = out["label"].map(lambda x: classify_label(x)[0])
    out["severity"] = out["label"].map(lambda x: classify_label(x)[1])
    return out


def train_and_detect():
    os.makedirs(MODEL_DIR, exist_ok=True)

    print("Sampling flows from the full dataset...")
    df = load_balanced_sample()
    print(f"Sample size: {len(df)} flows")
    print("\nFlows per category in the sample:")
    print(df["category"].value_counts())

    feature_cols = [c for c in df.columns if c not in ("label", "category", "severity", "predicted_label", "source_row")]
    X = df[feature_cols]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    rf = RandomForestClassifier(n_estimators=100, max_depth=20, random_state=42,
                                class_weight="balanced", n_jobs=-1)
    rf.fit(X_train, y_train)

    print("\nRandom Forest report (per attack type):")
    print(classification_report(y_test, rf.predict(X_test), zero_division=0))

    df["predicted_label"] = rf.predict(X)

    iso = IsolationForest(contamination="auto", random_state=42, n_jobs=-1)
    iso.fit(X)
    df["is_anomaly"] = (iso.predict(X) == -1).astype(int)
    df["anomaly_score"] = -iso.score_samples(X)

    is_attack = (df["label"] != "Normal Traffic").astype(int)
    print("\nIsolation Forest vs real labels:")
    print(pd.crosstab(is_attack, df["is_anomaly"], rownames=["actual attack"],
                      colnames=["flagged anomaly"]))

    joblib.dump(rf, os.path.join(MODEL_DIR, "random_forest.joblib"))
    joblib.dump(iso, os.path.join(MODEL_DIR, "isolation_forest.joblib"))

    output_path = os.path.join(MODEL_DIR, "analyzed_evidence.csv")
    df.to_csv(output_path, index=False)
    print(f"\nSaved analyzed evidence to {output_path}")
    return df


if __name__ == "__main__":
    train_and_detect()