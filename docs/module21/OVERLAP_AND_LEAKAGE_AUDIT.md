# Module 21 — Overlap & Leakage Audit

- Reuses `compute_normalized_message_hash()` from `backend/app/ml/module19_dataset_audit.py`.
- Checks exact duplicates, `<num>`-folded normalized duplicates, and overlap against `reserved_eval_hashes` (quarantining any overlapping dataset).
- Keeps **Zenodo `25485809`**, **Module 18 independent holdouts**, and **`realistic-eval-v1.0.0`** strictly isolated (`EVALUATION_ONLY`).
- `evaluate_intake_readiness()` deduplicates normalized SHA-256 hashes across different dataset IDs before counting toward regional or `3,000`-row thresholds.
- **Limitation:** normalized SHA-256 hashing catches exact, case/whitespace, and digit-folded duplicates; semantic/fuzzy near-duplicate detection remains required once real non-synthetic training candidates arrive.
