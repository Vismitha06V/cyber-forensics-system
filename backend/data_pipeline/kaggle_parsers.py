import pandas as pd
from datetime import datetime, timedelta
from typing import Iterator, Dict

CSV_PATH = "data/kaggle_downloads/cicids2017_cleaned.csv"
CHUNK_SIZE = 50_000

# Flow features we keep as evidence data (these are used by the ML models later)
FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Packet Length Mean",
    "FIN Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
]


def classify_label(label: str) -> tuple[str, str]:
    """Map a raw CIC-IDS2017 attack label to (category, severity)."""
    label = str(label).strip().lower()
    if "normal" in label or "benign" in label:
        return "normal_traffic", "low"
    if "ddos" in label or "dos" in label:
        return "dos_attack", "critical"
    if "portscan" in label or "port scan" in label:
        return "port_scan", "high"
    if "brute" in label or "ssh" in label or "ftp" in label:
        return "brute_force", "high"
    if "bot" in label:
        return "botnet", "critical"
    if "web" in label or "sql" in label or "xss" in label:
        return "web_attack", "high"
    if "infiltration" in label or "heartbleed" in label:
        return "intrusion", "critical"
    return "anomalous_traffic", "medium"


def iter_events(csv_path: str = CSV_PATH) -> Iterator[Dict]:
    """Stream the CSV in chunks, yielding one evidence dict per flow."""
    base_time = datetime(2017, 7, 3, 9, 0, 0)  # CIC-IDS2017 capture start
    row_index = 0

    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_SIZE, low_memory=False):
        chunk.columns = chunk.columns.str.strip()
        for _, row in chunk.iterrows():
            label = row.get("Attack Type", "BENIGN")
            category, severity = classify_label(label)

            # No timestamp in this dataset, so events get sequential times
            # one second apart to preserve their order.
            timestamp = base_time + timedelta(seconds=row_index)
            row_index += 1

            features = {col: float(row[col]) for col in FEATURE_COLUMNS if col in row}

            yield {
                "evidence_id": f"cic_{row_index}",
                "timestamp": timestamp,
                "source_type": "network",
                "category": category,
                "severity": severity,
                "data": {
                    "dest_port": int(row.get("Destination Port", 0)),
                    "label": str(label).strip(),
                    "features": features,
                },
            }