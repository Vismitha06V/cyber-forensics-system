"""Make the two demo files for the judges' upload demo, from your own sealed sample.

Run from the project folder:  python tools/make_demo_files.py
Writes demo/demo_original.csv (500 real flows) and demo/demo_tampered.csv
(the same flows with three rows changed on purpose).
"""
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "models" / "analyzed_evidence.csv"
OUT = ROOT / "demo"
ROWS = 500
TAMPER_ROWS = [5, 120, 300]  # 0-based row positions that are altered in the tampered copy


def main():
    df = pd.read_csv(SOURCE, nrows=ROWS)
    OUT.mkdir(exist_ok=True)
    df.to_csv(OUT / "demo_original.csv", index=False)

    tampered = df.copy()
    for i in TAMPER_ROWS:
        current = tampered.at[i, "predicted_label"]
        tampered.at[i, "predicted_label"] = "Normal Traffic" if current != "Normal Traffic" else "Port Scanning"
    tampered.to_csv(OUT / "demo_tampered.csv", index=False)

    print(f"Wrote {len(df)} rows to {OUT / 'demo_original.csv'}")
    print(f"Wrote the same rows with {len(TAMPER_ROWS)} altered rows (positions {TAMPER_ROWS}) to {OUT / 'demo_tampered.csv'}")


if __name__ == "__main__":
    main()
