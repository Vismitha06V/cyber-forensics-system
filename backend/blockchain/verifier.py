import pandas as pd

from backend.blockchain.chain import EvidenceChain
from backend.blockchain.hasher import hash_record

CSV_PATH = "data/models/analyzed_evidence.csv"
BLOCK_SIZE = 1000


def seal_evidence(csv_path: str = CSV_PATH) -> EvidenceChain:
    """Hash every analyzed flow and seal them into blocks."""
    df = pd.read_csv(csv_path)
    df["row_id"] = range(len(df))
    records = df[["row_id", "label", "predicted_label", "is_anomaly"]].to_dict("records")

    chain = EvidenceChain()
    for start in range(0, len(records), BLOCK_SIZE):
        chain.add_block(records[start:start + BLOCK_SIZE])
    return chain


def verify_csv(chain: EvidenceChain, csv_path: str = CSV_PATH) -> dict:
    """Recheck the CSV against the sealed chain and report any altered rows."""
    ok, message = chain.verify()
    df = pd.read_csv(csv_path)
    df["row_id"] = range(len(df))
    records = df[["row_id", "label", "predicted_label", "is_anomaly"]].to_dict("records")
    altered = chain.verify_records(records)
    return {
        "chain_intact": ok,
        "chain_message": message,
        "records_checked": len(records),
        "altered_rows": altered,
        "altered_count": len(altered),
    }