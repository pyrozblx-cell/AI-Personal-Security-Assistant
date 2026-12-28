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

## Model Experimentation Decision
- **Broad model retraining NOT justified** in Module 19.
- Keep **`msg-v1.0.0`** unchanged and **`MODEL_PROMOTION_BLOCKED`**.
