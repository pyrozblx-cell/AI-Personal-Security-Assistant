# AI Personal Security Assistant

An educational, security-hardened web toolkit for analyzing suspicious **URLs** and **messages (SMS/email text)** using deterministic offline heuristics, optional offline-trained `.skops` ML models with bounded explainable hybrid scoring, optional threat intelligence, and optional privacy-safe user accounts/history.

> **Educational Prototype Warning:** This is an educational security prototype, **not** a certified fraud-detection system. A low-risk score does **not** establish that a message or URL is safe, and a high-risk score does **not** prove fraud. Never enter real passwords, OTPs, banking credentials, or private personal information into the analyzer.

---

## Problem & Approach

Everyday users encounter phishing links, lookalike domains, deceptive URL schemes, and urgent scam messages. Rather than claiming black-box certainty, this project pairs:

1. **Deterministic offline heuristics (always on)** — domain/PSL inspection, homograph and brand-impersonation checks, dangerous-scheme blocking, embedded URL extraction, and word-boundary scam cues.
2. **Optional, default-closed ML scoring (`ENABLE_ML=false` by default)** — `.skops` models loaded once at startup only when independently pinned SHA-256 hashes match, fused with strict caps so ML cannot suppress critical heuristic findings.
3. **Radical honesty about limitations** — every experiment is evaluated on untouched independent datasets with leakage checks, and underperforming candidate models are explicitly blocked from promotion (`msg-v1.0.0` remains retained).

---

## Main Features (Modules 1–16)

| Module(s) | Status | Key Capabilities |
| :--- | :--- | :--- |
| **1–2. Foundation & Heuristic Engine v2** | Complete | Python 3.12 (`uv`), offline PSL domain parsing (`tldextract`), IPv4/IPv6 & obfuscated IPs, IDN/punycode/mixed-script homographs, brand impersonation + leet-speak lookalikes, userinfo deception, dangerous scheme bypass, shortener subdomains, embedded URL extraction (max 5), deduplicated weighted scoring |
| **3. Secure Backend** | Complete | Pydantic Settings, security headers & CSP, explicit CORS allowlist, body size limits, sliding-window rate limiting, structured secret-redacting JSON logs, sanitized errors |
| **4. Reproducible ML Pipeline** | Complete | Official CC BY 4.0 UCI datasets (`PhiUSIIL` & `SMS Spam Collection`), SHA-256 provenance, `StratifiedGroupKFold` leakage-free splits, `.skops` serialization with default-closed allowlists |
| **5. Hybrid Inference & UI** | Complete | Load-once `ModelRegistry` with independent caller-side SHA-256 pins, offline `inference.py`, bounded explainable fusion (`ML_STANDALONE_CAP=48`, critical floors, separate embedded URL warnings), safe DOM frontend (`textContent` only) |
| **6, 11–14. Reliability & Unicode Research** | Complete | `realistic-eval-v1.0.0`, Zenodo `10.5281/zenodo.25485809` untouched evaluation, leakage verification (`compute_leakage_counts`), threshold-matched `TPR@5%FPR` / `FPR@95%TPR`, non-destructive script-aware Unicode/homoglyph telemetry (`unicode_norm.py`); `msg-v1.0.0` retained (`MODEL_PROMOTION_BLOCKED`) |
| **7–8. Optional Threat Intel & Auth** | Complete | Both disabled by default. HTTPS-only VirusTotal/custom JSON adapters with SHA-256-keyed TTL cache; salted `scrypt` auth + SQLite history storing only SHA-256 content digests (never raw URLs/messages) |
| **9–10. Deployment Hardening** | Complete | Non-root `Dockerfile` (`uid 10001`, optional `INSTALL_ML_INFERENCE`), read-only `docker-compose.yml` (`cap_drop: ALL`, `no-new-privileges`), CI Docker smoke test, `pip check`, tracked-file secret scan |
| **15–16. Productization & Public Release** | Complete | Accessible responsive UI, safety banners, safe example buttons, `0–100` risk meter, Known Limitations panel, `15s` request timeout, `X-Request-ID` error correlation, `SECURITY.md`, `CONTRIBUTING.md`, issue templates, architecture diagram, live-verified API docs, 5 real screenshots, `v0.1.0` pre-release |
| **17. Controlled Usability Validation** | **ENGINEERING COMPLETE — HUMAN VALIDATION WAIVED / NOT CONDUCTED** | Usability protocol, 10 synthetic scenarios (`module17-v1.0.0`), plain-language risk-communication & neutral `LOW` guidance box, 6 safe example buttons, 8 regression tests (human validation waived by project owner; `3` informal reports unverified) |
| **18. Detection Reliability Research** | Complete (`MODEL_PROMOTION_BLOCKED`) | Verified run `52151254480` baseline & failure audit, dataset/license audit, immutable 7-gate protocol, 9-candidate experiment log, adversarial reliability test suite; `msg-v1.0.0` retained |
| **19. Multi-Region Transactional SMS Audit** | Complete (`DATA_INSUFFICIENT`) | Audited 15 dataset sources, machine-readable provenance registry, pure-Python audit/leakage tooling, ISO 3166-1 alpha-2 allowlist & mandatory actual hash-evidence gate (Modules 19.1–19.3) |
| **20. Actual Dataset Acquisition** | Complete (`DATA_INSUFFICIENT`) | Downloaded & SHA-256 audited `finee-dataset` (`valid`/`test`, untagged `98.4%` synthetic mix), Bengali README & Zenodo `14607454` metadata; `19` total sources audited, `0` new accepted; `msg-v1.0.0` retained (`MODEL_PROMOTION_BLOCKED`) |
| **21. Academic Outreach & Controlled Intake** | Complete (`DATA_INSUFFICIENT`) | Drafted 3 owner-sendable outreach requests (`NOT_SENT`), implemented fail-closed JSONL intake + privacy redaction pipeline (`module21_intake.py`); expanded to `25` distinct tests in Module 22; `msg-v1.0.0` retained (`MODEL_PROMOTION_BLOCKED`) |
| **22. Outreach Execution & Test Gap Closure** | Complete (`DATA_INSUFFICIENT`) | Verified authoritative authors/institutions (`SMSDHL`, `Zenodo 25485809`), closed Module 21 test gap (`11 → 25` distinct tests), expanded delivery/payment SMS search; `0` emails sent (`NOT_SENT`), `0` new datasets accepted; `msg-v1.0.0` retained (`MODEL_PROMOTION_BLOCKED`) |

---

## Architecture Overview

See [docs/module16/ARCHITECTURE.md](docs/module16/ARCHITECTURE.md) for the full Mermaid system diagram showing request flow, middleware stack, heuristic engines, default-closed `ModelRegistry`, bounded hybrid scorer, optional threat-intel adapters, optional SQLite auth/history, and CI pipeline.

---

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Pydantic / Pydantic Settings, Uvicorn, `tldextract`
- **Frontend:** Vanilla HTML5, CSS3, JavaScript (CSP-compliant, safe DOM via `textContent` only)
- **ML (optional):** `numpy==2.5.5`, `scikit-learn==1.10.0`, `skops==0.16.0` (inference-only, no `pandas`)
- **Storage (optional):** SQLite (user-scoped history with SHA-256 digests only)
- **Quality & Ops:** `pytest`, `ruff`, `node --check`, Docker, GitHub Actions (Ubuntu Python 3.12)

---

## Quick Start (Local, Zero Paid Services)

### Option A: Heuristic-only (default, zero ML dependencies)

```bash
git clone https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant.git
cd AI-Personal-Security-Assistant/backend
uv venv --python 3.12 .venv
# Linux/macOS: source .venv/bin/activate | Windows: .\.venv\Scripts\activate
uv pip install -r requirements-dev.txt
APP_ENV=development python -m uvicorn app.main:app --reload --port 8000
```

- **Web UI:** `http://127.0.0.1:8000`
- **Health check:** `http://127.0.0.1:8000/api/health`
- **Local OpenAPI docs:** `http://127.0.0.1:8000/docs` (enabled only when `APP_ENV=development`)

### Option B: Hardened Docker (non-root, read-only)

```bash
docker compose up --build
```

### Optional Features (All Disabled by Default)

- **ML Inference (`ENABLE_ML=true`):** Install `backend/requirements-inference.txt`, place `.skops` + `metadata.json` files in `ML_MODELS_DIR`, and provide **independent** SHA-256 pins via `URL_MODEL_SHA256` and `MESSAGE_MODEL_SHA256`.
- **Threat Intelligence (`ENABLE_THREAT_INTEL=true`):** Defaults to `local_only` (zero network). Optional `virustotal` or `custom_json` require HTTPS endpoints and server-side API keys.
- **Accounts & History (`ENABLE_AUTH=true`):** Mounts `/api/auth/*` and `/api/history/*` backed by SQLite (`AUTH_DB_PATH`).

---

## Example URL & SMS Analysis

Live-verified responses captured against `app.main:create_app()` are documented in [docs/module16/API_EXAMPLES.md](docs/module16/API_EXAMPLES.md):

- **Suspicious URL:** `https://paypal-security-update.example/signin` → `risk_level: "high"`, `score: 55`, `analysis_mode: "heuristic_only"`, factor `brand_impersonation` (`critical_floor: true`).
- **Suspicious SMS:** `URGENT! Share your verification code immediately or your account will be suspended.` → `risk_level: "high"`, `score: 55`, factors `otp_mention` (`30`) + `urgency_pressure` (`25`).
- **Validation & rate limiting:** blank content → `HTTP 422`; exceeded sliding window → `HTTP 429`.

---

## Screenshots

Real screenshots captured from the live local app (`APP_ENV=development`, `ENABLE_ML=false`) via headless Google Chrome (no mockups or fake results). See [docs/module16/assets/README.md](docs/module16/assets/README.md) for full details.

### Main Dashboard
![Main dashboard showing educational safety banner, safe example buttons, and analysis form](docs/module16/assets/01-main-screen.png)

### URL Analysis Example (`Lookalike URL`)
![Suspicious lookalike URL analysis returning HIGH 55/100 with critical brand impersonation floor](docs/module16/assets/02-url-analysis-example.png)

### SMS Analysis Example (`Urgency / OTP lure`)
![Suspicious SMS analysis returning HIGH 55/100 with OTP mention and urgency pressure factors](docs/module16/assets/03-sms-analysis-example.png)

### Risk Explanation Breakdown
![Close-up of the 0-100 risk meter, heuristic vs ML status chips, explainable factors, and disclaimer](docs/module16/assets/04-risk-explanation.png)

### Known Limitations & Privacy Notice
![Known limitations panel highlighting 70.6% SMS FPR, 87.5% modern phishing FNR, and offline URL handling](docs/module16/assets/05-limitations-and-privacy.png)

> **Note on `06-api-docs.png` (pending):** FastAPI's `/docs` returns `HTTP 200`, but depends on external `cdn.jsdelivr.net` assets that are intentionally blocked by this project's strict Content-Security-Policy (`script-src 'self'`). The CSP was **not** weakened; raw OpenAPI JSON is available offline at `http://127.0.0.1:8000/openapi.json` when `APP_ENV=development`.

---

## Security & Privacy

- **Default-closed ML loading:** caller-side SHA-256 pins + explicit `skops` approved-type allowlists; metadata never authorizes its own types.
- **Privacy by design:** guest mode is stateless; optional history stores only SHA-256 content digests (never raw URLs/messages); logs redact secrets and avoid storing submitted content.
- **Safe offline analysis:** submitted URLs are never fetched, opened, or executed.
- **Disclosure policy:** see [SECURITY.md](SECURITY.md).

---

## Testing & CI Status

```bash
cd backend
python -m pytest -v -rs
python -m ruff check app tests
node --check ../frontend/app.js
```

**Verified Ubuntu Python 3.12 CI run on code:** [GitHub Actions run `52142582990`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52142582990) — **success** (`434 passed, 0 failed, 0 skipped`, `Container UID=10001`, `DOCKER_SMOKE_TEST_OK`, `SECRETS_AND_HYGIENE_OK` across 112 tracked files).

*(Note: docs-only commits do not re-trigger the path-filtered `ml-validation.yml` workflow.)*

---

## Measured Model Reliability & Known Limitations

- **Active SMS model remains `msg-v1.0.0` (`MODEL_PROMOTION_BLOCKED`).**
  - On untouched Zenodo `10.5281/zenodo.25485809` (`10,124` rows: `2,711` ham / `7,413` scam; balanced `5,422`): `Bal F1 = 0.7829`, `PR-AUC = 0.6288`, `Brier = 0.2243`, `TPR@5%FPR = 0.0063`, **transactional SMS FPR = 70.6%**.
  - On `realistic-eval-v1.0.0` (modern phishing cues): **FNR = 87.5%**.
  - Best Module 14 candidate (`m14_word_logreg_compact_E`) improved `PR-AUC` to `0.7599` and `Brier` to `0.1822` (`Real Mod FNR = 0.0000`), but **still failed 3 of 7 independent promotion gates** (`ind_smish_recall >= 0.95`, `ind_txn_fpr <= 0.4062`, `ind_bal_brier <= 0.15`).
- **URL benchmark skew:** in UCI PhiUSIIL, 100% of legitimate URLs are `https://` homepages with `path_length == 0`. Hybrid scoring mitigates raw ML false positives via `ML_STANDALONE_CAP=48`.
- **Single-instance SQLite:** optional auth/history uses SQLite; horizontal scaling requires PostgreSQL/Redis.
- **Windows local ML:** Windows Application Control may block compiled `scikit-learn` DLLs locally; use Docker or Ubuntu CI for ML training/inference.

---

## Zero-Cost Deployment Options (Researched, Not Deployed)

No public instance was deployed silently. Current zero-cost hosting comparison (verified 2026-12):

| Platform | Credit Card Required | Docker Support | Key Free-Tier Limits |
| :--- | :--- | :--- | :--- |
| **Render (Free Web Service)** | No | Yes | `0.1 CPU`, `512 MB RAM`, `750 hrs/mo`, sleeps after 15 min idle, `5 GB/mo` outbound, ephemeral disk |
| **Railway (Free Plan)** | No (GitHub verification) | Yes | `$5/mo` credit after 30-day trial, sleeps after 5–10 min idle |
| **Fly.io** | Yes | Yes | Ongoing `$5/mo` free allowance requires card |
| **Koyeb** | Yes | Yes | Verification hold; new accounts steered to paid |
| **Hugging Face Spaces (Docker)** | N/A | Paid only (`$9/mo` PRO) | Free tier restricted to Static HTML / shared ZeroGPU Gradio |

---

## Roadmap

1. Curate a larger, independently audited modern transactional SMS + smishing corpus to clear Module 13/14 promotion gates.
2. Add local browser-captured screenshots to `docs/module16/assets/`.
3. Support optional PostgreSQL/Redis backends for multi-instance deployments.
4. Expand multilingual and domain-specific phishing evaluations.

---

## Documentation Index

- [Architecture Overview](docs/module16/ARCHITECTURE.md)
- [API Examples (Live-Verified)](docs/module16/API_EXAMPLES.md)
- [Release Notes (`v0.1.0`)](docs/module16/RELEASE_NOTES.md)
- [Module 14 Final Report (Unicode & SMS Evaluation)](docs/module14/FINAL_REPORT.md)
- [Module 15 Final Report (Productization & Release Engineering)](docs/module15/FINAL_REPORT.md)
- [Module 16 Final Report (Public Release & Screenshots)](docs/module16/FINAL_REPORT.md)
- [Module 17 Usability Validation (Protocol, Template & Report)](docs/module17/FINAL_REPORT.md)
- [Module 18 Detection Reliability Research & Evaluation](docs/module18/FINAL_REPORT.md)
- [Module 19 Multi-Region Transactional SMS Dataset Audit](docs/module19/FINAL_REPORT.md)
- [Module 20 Actual Dataset Acquisition & Forensic Findings](docs/module20/FINAL_REPORT.md)
- [Module 21 Academic Outreach & Controlled Data Intake](docs/module21/FINAL_REPORT.md)
- [Module 22 Outreach Execution & Test Gap Closure](docs/module22/FINAL_REPORT.md)
- [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

---

## License & Dataset Attribution

No repository-wide license file has been added yet pending explicit redistribution review of all components. Datasets used in offline evaluation/training remain under their upstream licenses:

- [UCI PhiUSIIL Phishing URL Dataset (#967)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) — **CC BY 4.0**
- [UCI SMS Spam Collection (#228)](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) — **CC BY 4.0**
- [Zenodo SMS Dataset (`10.5281/zenodo.25485809`)](https://doi.org/10.5281/zenodo.25485809) — **CC BY 4.0**
- `realistic-eval-v1.0.0` (`backend/app/ml/eval_datasets.py`) — **MIT** (project-authored)
