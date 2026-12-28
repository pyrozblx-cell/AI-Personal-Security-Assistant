# Module 19 — Data Readiness Decision

## Decision

# **`DATA_INSUFFICIENT`**

*(Enforced programmatically by `backend/app/ml/module19_dataset_audit.py::evaluate_readiness()` against `datasets/provenance/module19_registry.json`.)*

## Pre-Declared Readiness Requirements & Statistical Justification
Established **before** evaluating any new candidate model:
- **Minimum legitimate transactional rows (non-eval):** **`>= 3,000`**
- **Minimum distinct regions:** **`>= 3`**
- **Minimum rows per region:** **`>= 500`**
  - *Justification:* At `n=500` per region, a 95% Wilson confidence interval around a 10% FPR spans roughly `±2.6` percentage points (versus `±8` pp at `n=50`). Across `>= 3` regions (`>= 3,000` total), this separates regional/source-style artifacts from genuine transactional cues.
- **Non-synthetic human-collected verified:** `True`
- **Explicit compatible license (`CC BY 4.0` / `MIT` / equivalent):** `True`
- **Never consume untouched independent evaluation set (`zenodo_25485809`):** `True`

## Exact Gap Analysis
| Requirement | Target | Current Usable (Non-Eval, Accepted) | Missing |
| :--- | ---: | ---: | ---: |
| Human-collected non-synthetic transactional ham rows | `3,000` | **`0`** | **`3,000` rows** |
| Qualifying distinct regions (`>= 500` rows each) | `3` | **`0`** | **`3` regions** |
| Regions needed | e.g., North America, Europe, South/SE Asia, Africa | `exais` (NG) & `audr` (EU) reserved strictly for **eval** | All `3+` training regions |
| Languages needed | English + major smishing scripts | English-only historical UCI | Modern multilingual ham |
| Transactional categories needed | Bank/card, UPI/payment, delivery, OTP/2FA, telecom, gov | Unbalanced/synthetic in `hf_sample_10k` | Human-verified balanced sets |
| Missing permissions / access | Explicit OSI/CC redistribution license | `NUS`, `Roman Urdu`, `ExAIS` mirror unclear; `OTP_INTENT` gated `HTTP 401` | Explicit publisher licenses / institutional access |

## Hardened Gate Enforcement (Module 19.1)

`evaluate_readiness()` now strictly validates the registry schema and thresholds first (`ValueError` on missing/malformed metadata or inconsistent thresholds), then counts a dataset **only** when **all** of the following hold:
1. `status == "ACCEPTED"` (`CONDITIONALLY_ACCEPTED`, `LICENSE_UNCLEAR`, `REJECTED`, `ACCESS_UNAVAILABLE` excluded).
2. `synthetic_status == "human_collected"` (synthetic, LLM-generated, or mixed/auto-labeled excluded).
3. `access_status == "acquired"` with a valid 64-character lowercase hex `sha256` digest.
4. `license` is in `COMPATIBLE_LICENSES` (`CC BY 4.0`, `MIT`, `Apache-2.0`, `CC0 1.0`).
5. `redistribution_allowed is True`.
6. `commercial_use_allowed is True` (when `require_commercial_use_allowed` is `True`, default).
7. `role != "untouched_independent_evaluation_only"` (never consumes the independent eval set).
8. `region` is an officially assigned **ISO 3166-1 alpha-2** code from the locally maintained 249-code allowlist `ISO_3166_1_ALPHA2` (zero runtime network calls; rejects `XX`, `ZZ`, lowercase, mixed, and undocumented codes). Duplicate records for the same region are merged so they cannot inflate `qualifying_regions`.
9. `transactional_ham_rows` is a positive integer.
10. `overlap_audit` metadata is present with `completed: true`, positive integer `unique_normalized_hashes`, and non-empty `method` string, **AND** actual normalized SHA-256 hash evidence must be supplied via `normalized_hashes_by_dataset` (Module 19.3). Metadata alone never substitutes for actual hash evidence: missing hash maps (`None`), missing dataset IDs, invalid SHA-256 digests, or `len(ds_hashes) != unique_normalized_hashes` all **fail closed**. Duplicate normalized hashes across different dataset IDs are counted only once so overlapping datasets cannot inflate the `3,000`-row threshold.

Every excluded dataset records explicit rejection reasons in `excluded_datasets`.

## Model Experimentation Decision
- **Broad model retraining NOT justified** in Module 19.
- Keep **`msg-v1.0.0`** unchanged and **`MODEL_PROMOTION_BLOCKED`**.
