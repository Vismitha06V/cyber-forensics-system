import pandas as pd
from backend.blockchain.chain import EvidenceChain

df = pd.read_csv("data/models/analyzed_evidence.csv", nrows=50)
df["row_id"] = range(len(df))

records = df[["row_id", "label", "predicted_label", "is_anomaly"]].to_dict("records")
chain = EvidenceChain()
chain.add_block(records[:25])
chain.add_block(records[25:])

print("Blocks:", len(chain.blocks))
print("Verify:", chain.verify())

# Simulate tampering with one record
records[10]["label"] = "Normal Traffic"
print("Tampered records:", chain.verify_records(records))