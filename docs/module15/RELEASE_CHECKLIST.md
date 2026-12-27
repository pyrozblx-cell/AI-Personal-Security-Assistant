# Module 15 — Release Checklist & Versioning Strategy

## Versioning Strategy
- Application version (`APP_VERSION` in `backend/app/core/config.py`): semantic versioning (`MAJOR.MINOR.PATCH`).
- ML models are versioned independently (`url-v1.0.0`, `msg-v1.0.0`) inside `MODEL_SPEC` in `backend/app/ml/registry.py`.
- Model promotion requires passing every pre-declared independent gate — never bump a model version merely to ship a release.

## Pre-Release Verification Checklist
- [ ] `git status` clean; no `.env`, secrets, raw datasets, `.skops`, `.pkl`, or `.joblib` files tracked.
- [ ] `python -m pytest -v -rs` passes with `0` failures and `0` unexpected skips (Ubuntu CI enforces `skipped=0`).
- [ ] `python -m ruff check app tests` passes cleanly.
- [ ] `node --check frontend/app.js` passes cleanly.
- [ ] `pip check` passes in clean inference-only environment (`requirements-inference.txt`, no `pandas`).
- [ ] Real-artifact `ModelRegistry` load test and live `ENABLE_ML=true` FastAPI E2E test pass.
- [ ] `REAL_FRONTEND_RENDER_OK` passes with zero unsafe DOM sinks (`innerHTML` / `outerHTML` / `document.write`).
- [ ] Hardened Docker image builds and passes smoke test (`UID=10001`, read-only rootfs, `cap_drop ALL`, `/api/health`, `/api/analyze`).
- [ ] Both `ENABLE_AUTH=false` (history `404`) and `ENABLE_AUTH=true` (digest-only SQLite) configurations pass tests.
- [ ] Known limitations (`KNOWN_LIMITATIONS.md`) and UI disclaimers accurately reflect the latest measured evaluation results.
- [ ] GitHub Actions CI passes on the exact release commit SHA.
- [ ] Immutable release-built `.skops` SHA-256 pins recorded externally (not read only from `metadata.json`).
