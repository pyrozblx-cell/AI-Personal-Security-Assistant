# Module 22 — Repository Audit

- **Starting `HEAD`:** `4583a493b066210af6027458b2072c2953d3d9e1` (`main`), clean working tree.
- **Tag `v0.1.0`:** unchanged at `182f84e5a451eb21d3a7f10a8817cda9f42a8c0c`.
- **Runtime defaults verified:** `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`; `url-v1.0.0`, `msg-v1.0.0` (`MODEL_PROMOTION_BLOCKED`).
- **Dataset registry:** `datasets/provenance/module19_registry.json` passes `validate_registry()`.
- **Discrepancy found:** `backend/tests/test_module21_intake.py` had **`11`** bundled test functions rather than **`>= 23`** distinct test functions. Resolved in Module 22 by expanding to **`25`** distinct test functions.
