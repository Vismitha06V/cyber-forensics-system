import pandas as pd

from backend.blockchain.verifier import seal_evidence, verify_csv

CSV_PATH = "data/models/analyzed_evidence.csv"
TAMPERED_PATH = "data/models/tampered_evidence.csv"
TAMPER_ROWS = [5, 1200, 20000]


def run_demo():
    print("=" * 60)
    print("STEP 1: Seal the original evidence into the blockchain")
    print("=" * 60)
    chain = seal_evidence(CSV_PATH)
    print(f"Blocks sealed: {len(chain.blocks)}")

    print("\nSTEP 2: Verify untouched evidence")
    result = verify_csv(chain, CSV_PATH)
    print(f"Chain intact: {result['chain_intact']} ({result['chain_message']})")
    print(f"Altered rows: {result['altered_count']} of {result['records_checked']}")

    print("\nSTEP 3: Tamper with the evidence (change 3 rows in a copy)")
    df = pd.read_csv(CSV_PATH)
    for r in TAMPER_ROWS:
        if df.loc[r, "label"] != "Normal Traffic":
            df.loc[r, "label"] = "Normal Traffic"
        else:
            df.loc[r, "label"] = "DoS"
    df.to_csv(TAMPERED_PATH, index=False)
    print(f"Changed rows: {TAMPER_ROWS}")

    print("\nSTEP 4: Verify the tampered evidence against the original chain")
    result = verify_csv(chain, TAMPERED_PATH)
    print(f"Altered rows detected: {result['altered_count']}")
    print(f"Rows flagged: {result['altered_rows']}")

    print("\n" + "=" * 60)
    if result["altered_count"] == len(TAMPER_ROWS):
        print("RESULT: All tampered rows were detected.")
    else:
        print("RESULT: Detection mismatch, check the output above.")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()