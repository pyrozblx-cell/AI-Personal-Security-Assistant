# ML Model Artifacts & Cards

This directory stores reproducible model artifacts, SHA-256 metadata, evaluation reports, and model cards.

## Directories
- `url-classification/` — Offline lexical/structural phishing URL classifier (`model.skops`, `metadata.json`, `evaluation_report.json`, `model_card.md`).
- `scam-detection/` — TF-IDF scam/spam message classifier (`model.skops`, `metadata.json`, `evaluation_report.json`, `model_card.md`).
- `phishing-detection/` — Reserved for future hybrid/ensemble artifacts (Module 5).

## Safe Serialization Policy
- Models are serialized using **`skops`** (`.skops`), **not** raw `pickle` or `joblib`, to reduce arbitrary code-execution risk.
- Always load models via `app.ml.artifacts.load_model_artifact()`, which verifies:
  1. The file's SHA-256 digest matches `metadata.json` (and optional caller-pinned checksum).
  2. Every type in the `.skops` object graph is in the explicitly recorded `trusted_types` allowlist.
- Never load untrusted model artifacts from unknown sources.

## Reproducing Training
From `backend/` (after installing `requirements-ml.txt`):
```powershell
.\.venv\Scripts\python.exe -m app.ml.download_datasets
.\.venv\Scripts\python.exe -m app.ml.train_url
.\.venv\Scripts\python.exe -m app.ml.train_message
```

> **Note:** Module 4 builds and evaluates these models offline only. Live API integration belongs to Module 5.
