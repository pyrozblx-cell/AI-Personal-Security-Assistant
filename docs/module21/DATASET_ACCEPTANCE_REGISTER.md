# Module 21 — Dataset Acceptance Register

Zero new datasets were promoted to `TRAINING_CANDIDATE` or accepted for training in Module 21.

| Dataset ID | Intake Category | Provenance / License Status | Outreach Status |
| :--- | :--- | :--- | :--- |
| `zenodo_25485809` | `EVALUATION_ONLY` | `CC BY 4.0`, verified SHA-256, reserved untouched eval | `NOT_SENT` (Target B) |
| `smsdhl_techrxiv` | `QUARANTINED` | Paper `CC BY 4.0`; raw dataset unavailable openly | `NOT_SENT` (Target A) |
| `finee_dataset` | `SYNTHETIC_ONLY` / `QUARANTINED` | `Apache-2.0`; untagged mix of claimed real + `150,100` synthetic | `NOT_SENT` (Target C) |
| `bengali_sms_smishing` | `QUARANTINED` | `MIT`; transactional & human-collection proof missing | — |
| `zenodo_14607454` | `QUARANTINED` | `CC BY 4.0`; `~338` core normal < `500`/region | — |
| `rc_mathew_upi_synthetic` | `SYNTHETIC_ONLY` | Explicitly `100%` synthetic | — |
| `junioralive_india_spam` | `REJECTED` | Severe label noise (Module 13) | — |
| `notd5a_malicious_benign` | `REJECTED` | `CC BY-NC 4.0` + AI mix + truncations (Module 13) | — |
| `mendeley_vmg875v4xs` | `REJECTED` | LLM-generated synthetic (Module 13) | — |
| `shaghayegh_smishing` | `REJECTED` | Circular keyword relabeling (Module 13) | — |

Historical `datasets/provenance/module19_registry.json` remains intact and passes `validate_registry()`.
