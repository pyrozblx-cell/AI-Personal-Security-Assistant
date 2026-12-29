# Module 21 — Controlled Data Intake Specification

Implemented in `backend/app/ml/module21_intake.py` (`run_dataset_intake()`, `evaluate_intake_readiness()`, `redact_sensitive_fields()`).

## Intake Categories
1. `TRAINING_CANDIDATE` — passed all provenance, hash, license, region, message-validation, and eval-overlap checks (**still requires explicit manual approval**; `requires_manual_approval=True`).
2. `EVALUATION_ONLY` — reserved evaluation datasets (`zenodo_25485809`, `realistic_eval_v1`, or `evaluation_only=True`).
3. `SYNTHETIC_ONLY` — explicitly synthetic / LLM-generated records.
4. `QUARANTINED` — unverified human provenance, invalid/unknown region, missing methodology, invalid UTF-8, eval overlap, or zero eligible transactional rows.
5. `REJECTED` — missing/incompatible license or SHA-256 mismatch.

## Privacy Guarantees
- Returns **counts and normalized SHA-256 digests only** — never stores or prints raw SMS content.
- `redact_sensitive_fields()` strips email addresses, phone numbers, 4–8 digit OTP codes, and account numbers from any diagnostic snippet.
- Zero automatic downloads at app startup; zero automatic training or model promotion.
