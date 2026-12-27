# Module 15 — Implementation Plan

## Scope & Guardrails
- **Branch:** `main` (starting from commit `c688921371bc7db677044aa674872681b030a4cb`, CI run `52140784246` green with `tests=429, skipped=0`).
- **Strict boundary:** Do **not** modify `msg-v1.0.0`, `registry.py`, `approved_types.py`, `hybrid_scorer.py`, promotion gates, or backend ML pipelines.
- **No paid services:** Strictly offline/local and free GitHub Actions verification.

## Planned Work
1. **Frontend Productization & Accessibility** (`frontend/index.html`, `frontend/styles.css`, `frontend/app.js`):
   - Clear educational prototype warning banner (low ≠ safe, high ≠ proof of fraud, false positives/negatives possible, never enter passwords/OTPs/banking credentials, never auto-blocks anything).
   - Skip-to-main link, high-contrast `:focus-visible` states, accessible ARIA labels, responsive mobile/desktop layout.
   - Safe one-click example buttons (RFC 2606 / benign / structural lookalike patterns — zero live network requests).
   - Live character counter (`0 / 10,000`), Clear button, visual risk-score meter, and honest "Known Limitations & Privacy" panel reflecting Module 13/14 measured metrics.
   - Reliability hardening in `app.js`: `AbortController` 15-second request timeout, `X-Request-ID` propagation on error messages, and defensive null checks so existing CI Node DOM tests remain 100% compatible.
   - Strict safe-DOM rendering (`textContent` / `createElement` only; zero `innerHTML` / `outerHTML` / `document.write`).
2. **Release, Privacy & Security Tests** (`backend/tests/test_module15_release.py`):
   - Verify disabled auth keeps `/api/history` closed (`404`), enabled auth initializes a fresh SQLite DB and stores digest-only history (never raw content).
   - Verify `X-Request-ID` propagation across `200`, `422`, and `429` responses.
   - Verify frontend HTML/JS safety contracts (no unsafe DOM sinks, required warnings & IDs present).
   - Verify `msg-v1.0.0` remains unchanged in `MESSAGE_MODEL_SPEC`.
3. **Complete Module 15 Documentation** (`docs/module15/`):
   - `IMPLEMENTATION_PLAN.md` (this file)
   - `PRODUCT_GUIDE.md`
   - `PRIVACY_AND_DATA_HANDLING.md`
   - `SECURITY_REVIEW.md`
   - `INSTALLATION.md`
   - `RELEASE_CHECKLIST.md`
   - `KNOWN_LIMITATIONS.md`
   - `FINAL_REPORT.md`
4. **Verification & CI Delivery**:
   - Local `pytest`, `ruff`, `node --check frontend/app.js`, Node DOM smoke test.
   - Commit logically, push to `main`, wait for Ubuntu GitHub Actions to pass (`skipped=0`, Docker smoke test OK, hygiene scan OK, E2E OK).
