from backend.blockchain.verifier import seal_evidence, verify_csv
from backend.timeline.timeline_builder import build_timeline, summary

chain = seal_evidence()
print("Blocks sealed:", len(chain.blocks))
print("Before tampering:", verify_csv(chain)["altered_count"], "altered rows")

timeline = build_timeline()
print("Summary:", summary(timeline))
print("First event:", timeline[0])