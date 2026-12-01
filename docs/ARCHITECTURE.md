# Architecture

This project is organized into four layers so the cryptographic integrity engine can be reused both by the CIC-IDS2017 ML pipeline/API and as a standalone CLI tool.

```text
+-------------------+       +-------------------+
|   evidence_cli    |       |      api.py       |
|  (CLI & bundles)  |       | (FastAPI + CORS)  |
+---------+---------+       +---------+---------+
          |                           |
          v                           v
+-------------------+       +-------------------+
|   evidence_core   |<------+      backend      |
| (hashing & chain) |       | (ML & blockchain) |
+-------------------+       +-------------------+
```

## 1. `evidence_core`

Shared, dependency-free core package (Python 3.11 standard library only):

- `evidence_core/hashing.py`: Canonical JSON serialization (`sort_keys=True`, compact separators) with SHA-256 record hashing (`hash_record`) and whole-file SHA-256 hashing (`hash_file`).
- `evidence_core/chain.py`: `Block` and `EvidenceChain` classes using a 64-zero `GENESIS_HASH`, linking each block to the previous block's SHA-256 hash, with `to_dict()` / `from_dict()` serialization and `verify()` / `verify_records()` checks.
- `evidence_core/seal.py`: `seal_csv(path, block_size=1000)` hashes all columns of every CSV row into blocks and returns a JSON-serializable chain dictionary; `verify_csv(seal, path)` verifies chain integrity and reports altered row numbers and a one-sentence summary.

## 2. `evidence_cli`

Installable command-line interface packaged via `pyproject.toml` (entry point `evidence = "evidence_cli.__main__:main"`):

- `evidence_cli/__main__.py`: `argparse` CLI with `main()` and two subcommands:
  - `evidence seal <file> --case <id> [--out DIR]`: Seals any CSV into `<id>.evbundle` JSON containing `case_id`, `created_at` (UTC), `source_filename`, `row_count`, `file_sha256`, `chain`, and `tool_version`.
  - `evidence check <bundle> <copy_csv>`: Verifies a CSV copy against a `.evbundle`, prints chain status, records checked, altered row numbers, and summary, and exits `0` if intact or `1` if altered.

## 3. `backend`

Forensic analysis and pipeline modules for CIC-IDS2017 network flows:

- `backend/data_pipeline/kaggle_parsers.py`: Streams `data/kaggle_downloads/cicids2017_cleaned.csv` and maps flow labels to categories and severities.
- `backend/ml_engine/ml_pipeline.py`: Trains Random Forest and Isolation Forest models and writes `data/models/analyzed_evidence.csv`.
- `backend/blockchain/`: `hasher.py` and `chain.py` re-export primitives from `evidence_core`; `verifier.py` seals and verifies the analyzed ML output columns (`row_id`, `label`, `predicted_label`, `is_anomaly`) used by `demo_tampering.py` and `api.py`.
- `backend/timeline/timeline_builder.py`: Builds ordered forensic timelines and summary counts from `analyzed_evidence.csv`.

## 4. `api.py` (and `frontend/index.html`)

FastAPI application with CORS enabled that seals `data/models/analyzed_evidence.csv` on startup and exposes:

- `GET /`: Service status and sealed block count.
- `GET /timeline`: Timeline summary and flow events.
- `GET /verify`: Verifies a target CSV path against the startup chain (consumed by `frontend/index.html`).
