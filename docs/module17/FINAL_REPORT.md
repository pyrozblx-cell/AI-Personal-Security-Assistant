# Module 17 — Final Report (Usability Findings, Risk Communication & Validation)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`
**Branch:** `main`
**Existing Release Tag (Unchanged):** `v0.1.0` → `182f84e5a451eb21d3a7f10a8817cda9f42a8c0c`
**Model Promotion Status:** **`MODEL_PROMOTION_BLOCKED`** (`msg-v1.0.0` retained)

> **Module 17 Status:** **In Progress — Risk-communication fixes and automated validation complete; confirmed human participant testing remains PENDING (`0` eligible participants).** Do not mark Module 17 complete until 5–10 eligible voluntary adult sessions are conducted and recorded.

---

## 1. Automated Validation

- **Scenario fixture:** `backend/tests/fixtures/module17/scenarios.json` (`module17-v1.0.0`, 10 synthetic scenarios covering all 10 required categories).
- **Regression suite:** `backend/tests/test_module17_usability.py` (**8 tests**, all passing):
  1. Fixture schema validation, unique IDs, and 10-category coverage.
  2. Contract, `X-Request-ID`, strict CSP (`script-src 'self'`), score-arithmetic invariants, factor/finding coherence, safe disclaimers, and zero raw scenario content in logs.
  3. Scenario risk interpretations matching current heuristic behavior (incl. `M17-10` subtle impersonation FN risk).
  4. Invalid (`422`) and oversized (`413`) inputs failing safely without `Traceback` or canary leakage.
  5. Built-in `Urgency / OTP lure` analyzed as `HIGH, 55/100` in `message` mode (and `MEDIUM, 30/100` if mistakenly submitted as `url`).
  6. Embedded URL extraction & heuristic checks for no URL, one URL, `>5` URLs (`embedded_url_truncated`), malformed/dangerous (`javascript:alert(1)`), shortened (`bit.ly`), and lookalike/userinfo URLs.
  7. Built-in `Legitimate delivery SMS` (`LOW, 0/100`) and `SMS with lookalike link` (`HIGH`, `embedded_url:brand_impersonation`) examples.
  8. Frontend risk-communication contract (`LOW` ≠ verified safe, `MEDIUM` caution + next step, `HIGH` protective action, plain-language labels, copy-friendly `" · "` tag separators, disabled ML chip clarification, neutral slate `LOW` badge, zero unsafe DOM sinks, and CI mode-code compatibility).
- **Local verification:** `test_module17_usability.py` + `test_module15_release.py` (`13 passed, 0 failed`), Ruff (`All checks passed!`), `node --check frontend/app.js` (exit `0`).
- **Ubuntu CI verification:** Pushed changes trigger both `release-validation.yml` and full `ml-validation.yml` (Docker smoke test, real-model E2E, full `pytest` with `skipped=0`, Ruff, JS, frontend VM render, secrets/hygiene). Exact run IDs/URLs are reported in the final delivery summary.

---

## 2. Preliminary Manual Usability Observations (Informal — Not Eligible Participant Data)

These observations came from **one informal testing interaction**. Adult eligibility and voluntary consent were **not** confirmed, so this interaction is **not** counted toward the 5–10 eligible participant requirement.

| Test | Observed Result | Investigation & Root Cause | Action Taken |
| :--- | :--- | :--- | :--- |
| **Test A — Legitimate URL** | `LOW, 0/100`; user unsure whether website is safe | UI lacked a prominent `LOW`-level guidance box and styled `LOW` in green-teal resembling a safety certification | Added `#recommended-action` box explicitly stating **"NOT a safety certification"** + changed `LOW` badge/meter to neutral slate-blue |
| **Test B — Lookalike URL** | `HIGH, 55/100` (PayPal impersonation); needed explicit action + copied factor text lacked spacing | Adjacent `<span>` pill tags had no text separator when copied (`"heuristiccriticalcritical floor+55"`) and used internal jargon | Added explicit **do not open / never share OTPs** `HIGH` guidance box, plain-language tags (`Rule check`, `Minimum high-risk score`), and `" · "` copy-friendly separators |
| **Test C — Urgency / OTP lure** | Reported as `LOW, 0/100` unexpectedly | Verified directly against `create_app()` + `POST /api/analyze`: exact built-in sample returns **`HIGH, 55/100`** (`otp_mention` `+30`, `urgency_pressure` `+25`) in `message` mode, and **`MEDIUM, 30/100`** (`malformed_url`) if submitted in `url` mode. **No backend defect reproduces `LOW, 0/100` for that exact text.** | Added regression test locking both `message` and `url` modes; documented honestly without altering scoring thresholds |
| **Test D — Supposed embedded-URL scenario** | `HIGH, 55/100`, embedded URL model `0 evaluated, 0 skipped` | Built-in `Urgency / OTP lure` text **contains no URL** (`extract_urls() == []`). Also, `embedded_url_model: disabled` reflected `ENABLE_ML=false` (ML model), which could be confused with heuristic URL checks (which *do* run automatically) | Added built-in **`SMS with lookalike link`** example (`embedded_url:brand_impersonation`) + updated disabled chip to note `rule-based link checks still run automatically` |
| **Test E — Everyday SMS** | `LOW, 0/100`; generic explanation insufficient | Same risk-communication gap as Test A; no legitimate transactional SMS example button existed | Added `#recommended-action` guidance for `LOW` + built-in **`Legitimate delivery SMS`** example |

---

## 3. Confirmed Eligible Participant Sessions

- **Eligible participants completed:** **`0` (PENDING)**
- **Consent & anonymity records:** _pending_
- Follow [USABILITY_TEST_PROTOCOL.md](USABILITY_TEST_PROTOCOL.md) and record only eligible, consented, anonymous sessions in [PARTICIPANT_TEST_RECORD.md](PARTICIPANT_TEST_RECORD.md).

---

## 4. Detection Reliability & Model Status (Unchanged)

- **Active SMS model:** `msg-v1.0.0` (`ENABLE_ML=false` by default).
- **Promotion status:** **`MODEL_PROMOTION_BLOCKED`**.
- **Measured transactional SMS FPR (Zenodo `10.5281/zenodo.25485809`):** **`70.6%`**.
- **Measured modern phishing FNR (`realistic-eval-v1.0.0`):** **`87.5%`**.
- No model weights, scoring thresholds, or promotion gates were altered.

---

## 5. Outstanding Limitations

1. **Confirmed human usability sessions pending (`0/5–10`).**
2. **Legacy SMS model reliability:** `70.6%` transactional SMS FPR and `87.5%` modern phishing FNR prevent production fraud-detection use.
3. **`06-api-docs.png` pending:** strict CSP (`script-src 'self'`) intentionally blocks FastAPI's external Swagger UI CDN assets.
4. **`HTTP 413` omits `X-Request-ID`:** `RequestSizeLimitMiddleware` runs outermost before `RequestLoggingMiddleware`.
5. **No repository-wide license file yet** pending explicit redistribution review of all components.
