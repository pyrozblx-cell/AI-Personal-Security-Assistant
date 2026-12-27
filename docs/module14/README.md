# Module 14 — SMS Security Reliability Upgrade

Module 14 adds an isolated, idempotent Unicode and homoglyph preprocessing system, expands leakage-checked model evaluation across 9 experimental candidates + baseline, runs comprehensive adversarial/multilingual/security tests, and enforces strict pre-declared promotion gates.

**Production decision:** `MODEL_PROMOTION_BLOCKED` (`MODULE14_COMPLETE_MODEL_PROMOTION_BLOCKED`)  
**Active runtime model:** `msg-v1.0.0` (unchanged; CI run `52139098903` artifact SHA-256 `24ff4e44813db152a0ed2075a7633f1ff5357627d5352e6ced8ae71a5836144d`).

## Documents
- [UNICODE_EVALUATION.md](UNICODE_EVALUATION.md) — Normalization design, modes A–E, telemetry, and ablation results.
- [DATASET_AUDIT.md](DATASET_AUDIT.md) — Dataset provenance, licenses, limitations, reconciliation, and leakage verification.
- [MODEL_COMPARISON.md](MODEL_COMPARISON.md) — Full comparison of `msg-v1.0.0` against 8 Module 14 candidates and promotion gates.
- [SECURITY_TESTING.md](SECURITY_TESTING.md) — Adversarial, multilingual, malformed-input, API, and CI verification coverage.
- [FINAL_REPORT.md](FINAL_REPORT.md) — Complete engineering summary, decision rationale, and remaining limitations.

## Architecture Summary
- Experimental preprocessing lives in `backend/app/ml/unicode_norm.py` (pure Python stdlib, zero runtime coupling).
- Experimental pipeline lives in `backend/app/ml/module14_sms_experiments.py` (lazy heavy ML imports, reuses Module 13 Phase 1 hardened reconciliation, leakage, canonical holdout, and threshold-matched metric helpers).
- Runtime `app.ml.features.preprocess_message()`, `app.ml.registry.MESSAGE_MODEL_SPEC`, `app.ml.approved_types.APPROVED_MODEL_TYPES`, and `app.services.hybrid_scorer` remain untouched.

## Reproduction (Ubuntu / Python 3.12)
```bash
cd backend
pip install -r requirements-dev.txt -r requirements-ml.txt
python -m app.ml.download_datasets
python -m app.ml.train_message
python -m app.ml.download_m11_datasets
python -m app.ml.download_m12_datasets
python -m app.ml.download_m13_datasets
python -m app.ml.module14_sms_experiments --output-dir ../ml-models/module14-report
python -m pytest -v -rs
python -m ruff check app tests
```
Verified on GitHub Actions run [`52139098903`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52139098903) (`tests=429, skipped=0, failures=0, errors=0`).
