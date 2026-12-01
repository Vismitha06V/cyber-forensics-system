# Cyber Forensics Evidence Integrity System

A system that analyzes network flow evidence with machine learning and seals it in a hash chain so any later change can be detected.

## Pipeline

1. **Parse**: `backend/data_pipeline/kaggle_parsers.py` streams the CIC-IDS2017 dataset (Kaggle) and maps each flow to a category and severity.
2. **Analyze**: `backend/ml_engine/ml_pipeline.py` trains a Random Forest to classify attack types and an Isolation Forest to flag anomalies.
3. **Hash and chain**: `backend/blockchain/hasher.py` and `chain.py` compute SHA-256 fingerprints and link them into blocks.
4. **Timeline**: `backend/timeline/timeline_builder.py` orders the analyzed flows.
5. **Verify**: `backend/blockchain/verifier.py` rechecks a CSV against the sealed chain and reports altered rows.
6. **API**: `api.py` exposes `/timeline`, `/verify`, and `/`.

## Run it

```bash
pip install -r backend/requirements.txt
python -m backend.ml_engine.ml_pipeline
python demo_tampering.py
uvicorn api:app --reload
```

Dataset: `ericanacletoribeiro/cicids2017-cleaned-and-preprocessed` on Kaggle. Place the CSV at `data/kaggle_downloads/cicids2017_cleaned.csv`.

## CLI usage

Install the `evidence` CLI in editable mode (Python 3.11+):

```bash
pip install -e .
```

Seal any CSV file into a portable `.evbundle` file:

```bash
evidence seal path/to/evidence.csv --case CASE-001 --out bundles/
```

Verify an untouched or copied CSV against the sealed `.evbundle` (returns exit code `0` if intact, `1` if altered):

```bash
evidence check bundles/CASE-001.evbundle path/to/copy.csv
```

If the `Scripts` directory is not on your Windows `PATH`, invoke the CLI with `python -m evidence_cli` instead of `evidence`.

Run the test suite:

```bash
pip install pytest
pytest
```

## Results

- Random Forest overall accuracy: 0.99 on a balanced sample of 29,091 flows.
- Tampering demo: 3 of 3 altered rows detected, 0 false positives on the untouched data.

## Limitations

- **Generated timestamps.** The dataset has no real timestamps, so events are placed one second apart. The timeline shows event order, not real attack times.
- **Balanced sampling.** Rare attack types are capped at 5,000 flows, so accuracy on the full, unbalanced traffic will differ.
- **Isolation Forest is a secondary signal.** It flags about 10% of flows, and not all flags match real attacks.
- **No IP addresses.** The cleaned dataset has no source or destination IPs, so the system cannot trace which hosts were involved.
- **Integrity only, not provenance.** The tool proves data is unchanged since sealing, not that the original collection was authentic.
- **Not court-certified.** This software is a technical integrity tool and is not court-certified.
## Architecture

Evidence flows through five stages, each in its own module:

    CIC-IDS2017 CSV (Kaggle)
       → parse & label        (backend/data_pipeline)
       → classify & detect    (backend/ml_engine)
       → hash & chain         (backend/blockchain)
       → timeline & verify    (backend/timeline, backend/blockchain)
       → API                  (api.py)

## How tamper detection works

Each analyzed flow is turned into a canonical JSON string with sorted keys, then hashed with SHA-256. Flows are grouped into blocks of 1,000. Each block stores the list of its record hashes, the hash of the previous block, and its own hash. The first block links to a fixed genesis hash.

If any record changes, its hash changes, and the block that holds it no longer matches. If a block is edited, its hash no longer matches, and the next block's stored link breaks. The verifier reports both cases: a broken block hash or chain link, and the exact row numbers whose hashes differ from the sealed values.

## Why these models

- **Random Forest** classifies each flow into an attack category. It handles mixed numeric features well and gives per-class results we can report.
- **Isolation Forest** is unsupervised, so it can flag unusual flows without labels. We use it only as a secondary signal because it is not a reliable attack detector on this data.
## How to run

Run these from the project root, in order.

1. Install the dependencies:

    pip install -r backend/requirements.txt

2. Download the dataset from Kaggle into `data/kaggle_downloads/`:

    kaggle datasets download -d ericanacletoribeiro/cicids2017-cleaned-and-preprocessed -p data/kaggle_downloads --unzip

3. Train the models and save the analyzed evidence:

    python -m backend.ml_engine.ml_pipeline

4. Run the tampering demo:

    python demo_tampering.py

5. Start the API:

    uvicorn api:app --reload

6. Open the endpoints in a browser:
   - http://127.0.0.1:8000/verify (expects "altered_count": 0)
   - http://127.0.0.1:8000/verify?path=data/models/tampered_evidence.csv (expects "altered_count": 3)
   - http://127.0.0.1:8000/docs (interactive API page)

Kaggle requires an API token in `~/.kaggle/kaggle.json` (or `C:\Users\<you>\.kaggle\kaggle.json` on Windows).
