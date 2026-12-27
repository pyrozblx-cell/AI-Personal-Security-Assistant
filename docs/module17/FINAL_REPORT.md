# Module 17 — Final Report (Closure Audit)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`
**Branch:** `main`
**Existing Release Tag (Unchanged):** `v0.1.0` → `182f84e5a451eb21d3a7f10a8817cda9f42a8c0c`
**Model Promotion Status:** **`MODEL_PROMOTION_BLOCKED`** (`msg-v1.0.0` retained)

---

## A. Implementation Status

| Deliverable | Commit | Status |
| :--- | :--- | :--- |
| Usability test protocol (`USABILITY_TEST_PROTOCOL.md`) | `0d045f3ab4579a43a457a082c1fc9f4322a3903b` | Done |
| Versioned synthetic scenario suite (`backend/tests/fixtures/module17/scenarios.json`, 10 scenarios) | `0d045f3ab4579a43a457a082c1fc9f4322a3903b` | Done |
| Automated usability/contract/privacy regression suite (`backend/tests/test_module17_usability.py`, 8 tests) | `0d045f3ab4579a43a457a082c1fc9f4322a3903b`, `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52` | Done |
| Risk-communication overhaul (`#recommended-action` for `LOW`/`MEDIUM`/`HIGH`, neutral slate `LOW` badge, plain-language tags + `" · "` copy separators, disabled embedded-URL ML chip clarification, 2 new safe built-in examples: `Legitimate delivery SMS` & `SMS with lookalike link`) | `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52` | Done |
| Re-captured live UI screenshots (`01`–`04`) matching updated interface | `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52` | Done |
| Anonymous participant record (`PARTICIPANT_TEST_RECORD.md`) | Updated in closure audit (`P01`–`P03` marked `PENDING_VERIFICATION`) | Pending human evidence |

**Invariants preserved:** `msg-v1.0.0`, `MODEL_PROMOTION_BLOCKED`, `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`, strict CSP (`script-src 'self'`), and existing scoring thresholds.

---

## B. Automated Validation

### Verified Ubuntu CI Runs on Code Commit `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52`
- **Module 4 ML Validation & Training:** [Run `52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480) — **success** (`7m 06s`):
  - Full `pytest` suite: **`tests=442, skipped=0, failures=0, errors=0`**
  - Ruff lint: **`All checks passed!`**
  - Frontend JavaScript syntax (`node --check frontend/app.js`): passed
  - Frontend VM real-ML rendering: **`REAL_FRONTEND_RENDER_OK`**
  - Secrets & hygiene scan: **`SECRETS_AND_HYGIENE_OK (134 tracked files scanned)`**
  - Hardened Docker smoke test: **`Container UID=10001`**, **`DOCKER_SMOKE_TEST_OK`**
- **Release & Docs Validation:** [Run `52151254425`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254425) — **success** (`28s`).

### Local Verification (Closure Audit)
- `ruff check app tests` → **`All checks passed!`**
- `node --check frontend/app.js` → exit code `0`.
- Hygiene & Markdown relative link check → **`HYGIENE_OK`**, **`DOC_LINKS_OK`**.
- Docs-only closure commits re-trigger `release-validation.yml` automatically on `main`.

---

## C. Human Usability Evidence

### 1. Confirmed Human Observations
- **Verified eligible participants completed:** **`0`**
- No individual participant record currently establishes adult eligibility (18+), voluntary informed consent, test date, and task-level responses.

### 2. Unverified Informal Observations
- **3 informal reports (`P01`, `P02`, `P03`)** are recorded as **`PENDING_VERIFICATION`** in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md) because individual responses, dates, adult eligibility, and voluntary consent were not supplied.
- Preliminary informal feedback from earlier interaction (`Tests A–E`) led to the `LOW`/`MEDIUM`/`HIGH` risk-communication fixes, plain-language copy separators, `Legitimate delivery SMS`, and `SMS with lookalike link` examples documented in commit `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52`.
- Verification of the reported `Urgency / OTP lure` `LOW, 0/100` anomaly confirmed the exact built-in sample returns **`HIGH, 55/100`** in `message` mode and **`MEDIUM, 30/100`** in `url` mode — **no backend defect reproduced `LOW, 0/100`**.

### 3. Usability Assessment Matrix

| Area | Automated Evidence | Human Evidence |
| :--- | :--- | :--- |
| `LOW` ≠ verified safe | Verified (`#recommended-action` + neutral slate badge + test) | `PENDING_VERIFICATION` |
| `MEDIUM` caution & independent verification | Verified (`#recommended-action` + test) | `PENDING_VERIFICATION` |
| `HIGH` do not open / interact | Verified (`#recommended-action` + test) | `PENDING_VERIFICATION` |
| Score ≠ probability of fraud | Verified (disclaimer + guidance text + test) | `PENDING_VERIFICATION` |
| Disabled ML ≠ disabled rule checks | Verified (chip text + test) | `PENDING_VERIFICATION` |
| Privacy explanation understandable | Verified (UI text + guest/digest tests) | `PENDING_VERIFICATION` |
| Error recovery from invalid input | Verified (`422`/`413` safe responses + inline alert) | `PENDING_VERIFICATION` |

---

## D. Remaining Limitations

- **`msg-v1.0.0` measured limitations (unchanged):**
  - **`70.6%`** transactional SMS false-positive rate (Zenodo `10.5281/zenodo.25485809`).
  - **`87.5%`** modern phishing SMS false-negative rate (`realistic-eval-v1.0.0`).
- **No production certification** — educational prototype only.
- **No public deployment** — verified local/Docker runtime only.
- **`06-api-docs.png` pending** — strict CSP (`script-src 'self'`) intentionally blocks FastAPI's external Swagger UI CDN assets.
- **`HTTP 413` omits `X-Request-ID`** — `RequestSizeLimitMiddleware` runs outermost before `RequestLoggingMiddleware`.
- **No repository-wide license file yet** pending explicit redistribution review of all components.
- **GitHub Actions Node.js 20 deprecation warning** (actions forced to Node.js 24).

---

## E. Final Status

# **ENGINEERING COMPLETE — HUMAN VALIDATION WAIVED / NOT CONDUCTED**

The project owner has decided **not** to recruit additional human participants. Engineering deliverables, risk-communication fixes, regression tests, Docker smoke tests, hygiene checks, and CI validations are complete and verified green. Human usability testing was **waived by the project owner and not conducted as a verified study**. The three informal tester reports remain unverified and are **not** counted as eligible participants. Module 18 proceeds with this limitation explicitly documented.
