import csv

from evidence_core import seal_csv, verify_csv

CSV_PATH = "data/models/analyzed_evidence.csv"
TAMPERED_PATH = "data/models/tampered_evidence.csv"
TAMPER_ROWS = [5, 1200, 20000]  # 0-based data row numbers


def tamper_copy(source: str, target: str, rows: list) -> None:
    """Copy the CSV and change exactly one cell in each target row.

    Uses the csv module (not pandas), so every other cell keeps its exact text.
    """
    with open(source, newline="", encoding="utf-8") as f:
        table = list(csv.reader(f))

    label_col = table[0].index("label")
    for r in rows:
        line = r + 1  # line 0 is the header
        current = table[line][label_col]
        table[line][label_col] = "Normal Traffic" if current != "Normal Traffic" else "DoS"

    with open(target, "w", newline="", encoding="utf-8") as f:
        csv.writer(f, lineterminator="\n").writerows(table)


def run_demo():
    print("=" * 60)
    print("STEP 1: Seal the original evidence into the blockchain")
    print("=" * 60)
    seal = seal_csv(CSV_PATH)
    print(f"Blocks sealed: {len(seal['blocks'])}")

    print("\nSTEP 2: Verify untouched evidence")
    result = verify_csv(seal, CSV_PATH)
    print(f"Chain intact: {result['chain_intact']} ({result['chain_message']})")
    print(f"Altered rows: {result['altered_count']} of {result['records_checked']}")

    print("\nSTEP 3: Tamper with the evidence (change 3 rows in a copy)")
    tamper_copy(CSV_PATH, TAMPERED_PATH, TAMPER_ROWS)
    print(f"Changed rows: {TAMPER_ROWS}")

    print("\nSTEP 4: Verify the tampered evidence against the original seal")
    result = verify_csv(seal, TAMPERED_PATH)
    print(f"Altered rows detected: {result['altered_count']}")
    print(f"Rows flagged: {result['altered_rows']}")

    print("\n" + "=" * 60)
    if result["altered_rows"] == TAMPER_ROWS:
        print("RESULT: All tampered rows were detected.")
    else:
        print("RESULT: Detection mismatch, check the output above.")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()