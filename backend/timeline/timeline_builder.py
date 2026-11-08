import pandas as pd
def build_timeline(csv_path: str = "data/models/analyzed_evidence.csv") -> list:
    """Return flows in time order, with the fields an investigator needs."""
    from datetime import datetime, timedelta
    df = pd.read_csv(csv_path)
    base = datetime(2017, 7, 3, 9, 0, 0)
    df["timestamp"] = df["source_row"].apply(lambda r: base + timedelta(seconds=int(r)))
    df = df.sort_values("timestamp").reset_index(drop=True)

    timeline = []
    for _, row in df.iterrows():
        timeline.append({
            "timestamp": row["timestamp"].isoformat(),
            "label": row["label"],
            "predicted_label": row["predicted_label"],
            "category": row["category"],
            "severity": row["severity"],
            "is_anomaly": bool(row["is_anomaly"]),
            "anomaly_score": round(float(row["anomaly_score"]), 4),
        })
    return timeline


def summary(timeline: list) -> dict:
    """Counts for the dashboard."""
    total = len(timeline)
    anomalies = sum(1 for e in timeline if e["is_anomaly"])
    by_category = {}
    for e in timeline:
        by_category[e["category"]] = by_category.get(e["category"], 0) + 1
    return {"total": total, "anomalies": anomalies, "by_category": by_category}