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

## Results

- Random Forest overall accuracy: 0.99 on a balanced sample of 29,091 flows.
- Tampering demo: 3 of 3 altered rows detected, 0 false positives on the untouched data.

## Limitations

- **Generated timestamps.** The dataset has no real timestamps, so events are placed one second apart. The timeline shows event order, not real attack times.
- **Balanced sampling.** Rare attack types are capped at 5,000 flows, so accuracy on the full, unbalanced traffic will differ.
- **Isolation Forest is a secondary signal.** It flags about 10% of flows, and not all flags match real attacks.
- **No IP addresses.** The cleaned dataset has no source or destination IPs, so the system cannot trace which hosts were involved.

