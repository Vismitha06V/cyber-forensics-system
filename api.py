from fastapi import FastAPI

from backend.blockchain.verifier import seal_evidence, verify_csv
from backend.timeline.timeline_builder import build_timeline, summary

CSV_PATH = "data/models/analyzed_evidence.csv"

app = FastAPI(title="Cyber Forensics Evidence Integrity System")
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Seal the evidence once at startup so every request checks against the same chain
chain = seal_evidence(CSV_PATH)


@app.get("/")
def root():
    return {"status": "running", "blocks": len(chain.blocks)}


@app.get("/timeline")
def get_timeline(limit: int = 100):
    timeline = build_timeline(CSV_PATH)
    return {
        "summary": summary(timeline),
        "events": timeline[:limit],
    }


@app.get("/verify")
def verify(path: str = CSV_PATH):
    """Check a CSV against the sealed chain. Pass ?path=data/models/tampered_evidence.csv to test tampering."""
    return verify_csv(chain, path)
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
data/kaggle_downloads/
data/models/
venv/