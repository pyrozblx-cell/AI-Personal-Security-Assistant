# Module 17 — Final Report (Controlled Real-World Usability Validation)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`
**Branch:** `main`
**Existing Release Tag (Unchanged):** `v0.1.0` → `182f84e5a451eb21d3a7f10a8817cda9f42a8c0c`
**Model Promotion Status:** **`MODEL_PROMOTION_BLOCKED`** (`msg-v1.0.0` retained)

> **Module 17 Completion Status:** **75% complete (human participant testing PENDING).** Automated validation, reproducible protocol, synthetic scenario fixture suite, blank privacy-safe recording template, and documentation are complete. Actual 5–10 human participant sessions have **not** been conducted and are **not** fabricated.

---

## A. Automated Validation

### Suite Executed
- **New scenario fixture:** `backend/tests/fixtures/module17/scenarios.json` (`module17-v1.0.0`, 10 synthetic scenarios covering all 10 required categories).
- **New automated test module:** `backend/tests/test_module17_usability.py` (`4 passed, 0 failed`):
  1. Fixture schema validation, unique IDs, required fields, and full 10-category coverage.
  2. Contract, `X-Request-ID`, strict CSP (`script-src 'self'`), score-arithmetic invariants, factor/finding coherence, safe disclaimer phrasing (no `"guaranteed safe"` / `"proven fraud"`), and zero raw scenario content in application logs.
  3. Scenario-specific runtime behavior (`M17-01` low, `M17-02` high `brand_impersonation`, `M17-03` high userinfo deception, `M17-06` high `otp_mention` + `urgency_pressure`, `M17-07` low benign transactional, `M17-08` low Vietnamese UTF-8, `M17-10` low subtle impersonation documenting FN risk).
  4. Invalid (`422`) and oversized (`413`) inputs fail safely without `Traceback` or canary leakage into logs.

### Local Verification Results (Windows, Python 3.12.15, no ML libs)
- **`test_module17_usability.py`:** `4 passed, 0 failed` (`0.95s`).
- **Full available non-ML `pytest` suite:** **`399 passed, 0 failed, 4 skipped`** (excluding `test_ml_pipeline.py`, `test_module11_ml.py`, `test_module12_sms.py`, and `test_fresh_subprocess_features_does_not_import_pandas`).
  - Skips (`4`):
    1. `tests/test_e2e_real_models.py:66` — real `.skops` artifacts and SHA-256 pins provisioned only in Ubuntu CI.
    2. `tests/test_module13_validation.py:243` — requires `numpy`.
    3. `tests/test_module13_validation.py:262` — requires `numpy`.
    4. `tests/test_registry.py:338` — Windows unprivileged symlink creation (`WinError 1314`).
- **Ruff lint (`python -m ruff check app tests`):** `All checks passed!`
- **Frontend JS syntax (`node --check frontend/app.js`):** exit code `0`.

### Ubuntu CI Verification
Because Module 17 adds files under `backend/tests/**`, pushing to `main` triggers **both** `release-validation.yml` and the full `ml-validation.yml` workflow. Exact run URLs and conclusions are reported in the commit/PR delivery summary after completion.

---

## B. Human Usability Testing

- **Actual participants completed:** **`0` (PENDING)**
- **Tasks completed:** _pending_
- **Confusion observed:** _pending_
- **Defects reported by participants:** _pending_
- **Completion status:** **Not started.** Follow [USABILITY_TEST_PROTOCOL.md](USABILITY_TEST_PROTOCOL.md) and record anonymous sessions strictly in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md).

---

## C. Detection Reliability (Unchanged)

No new independently labeled dataset was added and no model was retrained or promoted in Module 17. Existing verified benchmark findings remain authoritative:

- **Active SMS model:** `msg-v1.0.0` (`ENABLE_ML=false` by default).
- **Promotion decision:** **`MODEL_PROMOTION_BLOCKED`** (all 9 Module 14 candidates failed independent promotion gates).
- **Measured transactional SMS FPR (Zenodo `10.5281/zenodo.25485809`):** **`70.6%`**.
- **Measured modern phishing FNR (`realistic-eval-v1.0.0`):** **`87.5%`**.
- **Synthetic scenario caveat:** `M17-01` through `M17-10` test UI usability, explanation coherence, and contract safety — they do **not** represent real-world prevalence or detector accuracy.

---

## D. Defects & Outstanding Issues

### New Reproducible Defects Found in Module 17
- **None** identified in the automated usability/contract checks (all 4 new tests passed on the first run; no runtime source edits required).

### Existing Outstanding Issues
1. **Human usability sessions pending (`0/5–10`):** required to complete Module 17 to 100%.
2. **Legacy SMS model reliability:** `70.6%` transactional SMS FPR and `87.5%` modern phishing FNR preclude production fraud-detection use.
3. **`06-api-docs.png` screenshot pending:** strict CSP (`script-src 'self'`) intentionally blocks FastAPI's external Swagger UI CDN assets.
4. **`HTTP 413` omits `X-Request-ID`:** `RequestSizeLimitMiddleware` runs outermost before `RequestLoggingMiddleware`.
5. **No repository-wide license file yet** pending explicit redistribution review of all components.
