# AI Personal Security Assistant

An educational, security-hardened web toolkit for analyzing suspicious **URLs** and **messages (SMS/email text)** using deterministic offline heuristics, optional offline-trained `.skops` ML models with bounded explainable hybrid scoring, optional threat intelligence, and optional privacy-safe user accounts/history.

> **Disclaimer:** This is an educational prototype — **not** production-certified security software. Risk scores are heuristic/statistical pattern indicators, **not** real-world probabilities of fraud. A low score does not prove content is safe; a high score does not prove fraud.

---

## Capabilities (Modules 1–10)

| Module | Status | Highlights |
| :--- | :--- | :--- |
| **1. Foundation & Testing** | Complete | Python 3.12 (`uv`), split dependencies, `FRONTEND_DIR` resolution, malformed URL handling, API tests, frontend error handling |
| **2. Hardened Heuristic Engine v2** | Complete | Offline PSL domain parsing (`tldextract`), IPv4/IPv6 & obfuscated IP checks, IDN/punycode/mixed-script homograph detection, brand impersonation + leet-speak lookalikes, userinfo deception, dangerous scheme bypass, shortener subdomains, embedded URL extraction (max 5), word-boundary cues, deduplicated weighted scoring |
| **3. Secure Backend Architecture** | Complete | Pydantic Settings, security headers & CSP, explicit CORS allowlist, chunked-stream body size limits, sliding-window rate limiting, structured secret-redacting JSON logs, sanitized error handling |
| **4. Reproducible ML Pipeline** | Complete | Official CC BY 4.0 UCI datasets (`PhiUSIIL` & `SMS Spam Collection`), SHA-256 provenance, `StratifiedGroupKFold` leakage-free splits, `HistGradientBoostingClassifier` (URL) & calibrated `LinearSVC` (SMS), `.skops` serialization with default-closed allowlists |
| **5. Hybrid Inference & UI** | Complete | Load-once `ModelRegistry` with independent caller-side SHA-256 pins, offline `inference.py`, bounded explainable fusion (`ML_STANDALONE_CAP=48`, overlap discounting, HTTP-only guard, critical floors, separate embedded URL warnings), safe DOM frontend (`textContent` only) |
| **6. Real-World Reliability** | Complete | Independent evaluation benchmark (`realistic-eval-v1.0.0`, SHA-256 verified), PhiUSIIL shortcut investigation, Wikipedia counterfactual probes, 3-model comparison, calibrated `LinearSVC` term weights, token-level leet-speak fix (`g00gle-verify`, `rnicrosoft-support`) |
| **7. Threat Intelligence** | Complete | Offline typosquatting (Damerau-Levenshtein), entropy & shortener indicators; optional HTTPS-only VirusTotal / custom JSON adapters with SHA-256-keyed bounded TTL cache, rate limits, timeouts, graceful failure (never treats unavailable as safe) |
| **8. Optional Auth & History** | Complete | Disabled by default (guest mode intact); salted `scrypt` password hashing, SHA-256-hashed opaque sessions (`HttpOnly; SameSite=Lax; Secure`), timing-safe login, auth rate limiting, user-isolated SQLite history storing only SHA-256 content digests (never raw URLs/messages), retention purge |
| **9. Deployment Hardening** | Complete | Multi-mode `Dockerfile` (`INSTALL_ML_INFERENCE`), non-root `appuser` (`uid 10001`), read-only `docker-compose.yml` (`cap_drop: ALL`, `no-new-privileges`), complete `.env.example`, CI Docker smoke test, `pip check`, tracked-file secret scan |
| **10. Audit & Documentation** | Complete | Updated API, architecture, deployment, security, and release documentation; full regression suite verified in Ubuntu CI |

---

## Project Structure

```text
.
├── .github/workflows/ml-validation.yml   # Ubuntu CI: datasets, training, E2E ML, Docker, tests, Ruff, JS, secrets
├── .env.example                          # Complete documented configuration template
├── Dockerfile                            # Hardened non-root container (heuristic-only or ML-inference build arg)
├── docker-compose.yml                    # Read-only, cap_drop ALL, localhost-bound Compose setup
├── backend/
│   ├── app/
│   │   ├── api/                          # routes.py, auth_routes.py
│   │   ├── core/                         # config, logging, middleware, rate_limit, exceptions, auth, storage
│   │   ├── ml/                           # approved_types, artifacts, registry, features, data_prep, train_*, verify_*, eval_*
│   │   ├── services/                     # url_analyzer, message_analyzer, analyzer, hybrid_scorer, inference, threat_intel
│   │   ├── main.py                       # create_app() factory + FastAPI lifespan
│   │   └── schemas.py                    # Pydantic request/response contracts
│   ├── tests/                            # Unit, integration, security, ML, registry, hybrid, real-model E2E, auth, deploy tests
│   ├── requirements.txt                  # Core runtime dependencies (zero ML libs)
│   ├── requirements-inference.txt        # Pinned ML inference dependencies (no pandas)
│   ├── requirements-ml.txt               # Training-only ML dependencies
│   └── requirements-dev.txt              # Test & lint dependencies
├── datasets/provenance/                  # CC BY 4.0 UCI & realistic-eval-v1.0.0 provenance JSON (no raw datasets)
├── docs/                                 # api-documentation.md, architecture.md, deployment-guide.md, release-checklist.md
├── frontend/                             # index.html, styles.css, app.js (safe DOM, CSP-compliant)
└── ml-models/README.md                   # Model artifacts directory (binaries not committed)
```

---

## Quick Start

### Heuristic-only (default, zero ML deps required)
```bash
cd backend
uv venv --python 3.12 .venv
# Linux/macOS: source .venv/bin/activate | Windows: .\.venv\Scripts\activate
uv pip install -r requirements-dev.txt
python -m uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000`. Health endpoint: `http://127.0.0.1:8000/api/health`.

### Optional features (all disabled by default)
- **ML Inference (`ENABLE_ML=true`):** Install `backend/requirements-inference.txt` (pinned `numpy==2.5.5`, `scikit-learn==1.10.0`, `skops==0.16.0`, no `pandas`), place `.skops` + `metadata.json` files in `ML_MODELS_DIR`, and pass **independent** SHA-256 pins via `URL_MODEL_SHA256` and `MESSAGE_MODEL_SHA256`.
- **Threat Intelligence (`ENABLE_THREAT_INTEL=true`):** Defaults to `local_only` (zero network). Optional `virustotal` or `custom_json` require HTTPS endpoints and server-side API keys.
- **Accounts & History (`ENABLE_AUTH=true`):** Enables `/api/auth/*` and `/api/history/*` backed by SQLite (`AUTH_DB_PATH`). Guest analysis stays stateless.

See [docs/deployment-guide.md](docs/deployment-guide.md) for Docker and production reverse-proxy guidance.

---

## Datasets, Licenses & Real-World Reliability (Module 6)

| Dataset | License | Role |
| :--- | :--- | :--- |
| [UCI PhiUSIIL Phishing URL Dataset (#967)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | CC BY 4.0 | URL model training/validation/held-out test (grouped by `eTLD+1`) |
| [UCI SMS Spam Collection (#228)](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | Message model training/validation/held-out test (grouped by template) |
| `realistic-eval-v1.0.0` (`backend/app/ml/eval_datasets.py`) | MIT (project-authored) | Separate reliability & shortcut evaluation (SHA-256 verified, never trained on) |

### Measured Benchmark vs Real-World Findings (CI Run `51970412612`)
- **Held-out UCI benchmark metrics:** URL (`url-v1.0.0` HGB, 22 features) `F1=0.9961`, `ROC-AUC=0.9983`, `PR-AUC=0.9987`; Message (`msg-v1.0.0` calibrated `LinearSVC`) `F1=0.9531`, `ROC-AUC=0.9965`, `PR-AUC=0.9890`.
- **Why benchmark metrics ≠ real-world reliability (root cause proved):**
  - In PhiUSIIL training data, **100.00%** of legitimate URLs use `https://`, **0.00%** have a path (`path_length > 0`), **0.00%** have a query, **0.00%** have special chars, and all have `num_slashes == 2.0`. Adding a single trailing slash to `https://www.wikipedia.org` jumps the raw URL score from **`0.003114`** to **`0.999984`** (permutation importance: `is_https = 0.1932`, `num_slashes = 0.1211`).
  - On `realistic-eval-v1.0.0` (64 URLs): raw `url-v1.0.0` had **78.95% FPR** (`F1=0.6341`); shortcut-ablated 14-feature HGB/LogReg still had **55.26–57.89% FPR** (`F1=0.7027–0.7123`). With the **hybrid standalone cap (`48`)**, `hybrid_url_v1_high_risk` achieved **2.63% FPR**, **95.00% precision**, **73.08% recall**, **F1=0.8261** (only FP: hyphenated dictionary-brand trade-off `chase-photography.example`).
  - On `realistic-eval-v1.0.0` (42 messages): `msg-v1.0.0` scored `F1=0.5116`, `FPR=0.3750`, `FNR=0.5769` — top learned weights were `__num__` (`+4.2872`), `__url__` (`+1.9440`), and `__money__` (`+1.7794`), causing 75% FP on benign transactional messages (order IDs, receipts) and 87.5% FN on modern OTP/bank phishing without 2011 UK spam cues.

---

## Testing & CI Verification

```bash
cd backend
python -m pytest -v -rs
python -m ruff check app tests
node --check ../frontend/app.js
```

GitHub Actions (`.github/workflows/ml-validation.yml`) runs on Ubuntu Python 3.12 and verifies:
1. Official dataset downloads, SHA-256 provenance, and group/vocabulary isolation.
2. URL and message model training, evaluation, `.skops` verification, and Module 6 reliability report.
3. Clean inference-only venv (`requirements-inference.txt`, no `pandas`) loading real artifacts and serving live `ENABLE_ML=true` HTTP requests with independent `sha256sum` pins.
4. Real ML-enabled API responses rendered safely by `frontend/app.js`.
5. Complete `pytest` suite (`skipped=0` enforced), Ruff, `node --check`, `pip check`, tracked-file secret scan, and hardened non-root/read-only Docker build & runtime smoke test.

---

## Documentation
- [API Documentation](docs/api-documentation.md)
- [Architecture](docs/architecture.md)
- [Deployment & Operations Guide](docs/deployment-guide.md)
- [Security Controls, Testing & Release Checklist](docs/release-checklist.md)
- [Datasets Documentation](datasets/README.md)
- [ML Models Directory](ml-models/README.md)

## Known Limitations
- ML models are trained on historical/skewed public benchmarks (PhiUSIIL homepage skew; 2011 English SMS spam). Always treat ML scores as supporting signals behind heuristic guards and independent judgment.
- `realistic-eval-v1.0.0` is a small curated regression set (64 URLs, 42 messages), not a replacement for large, continuously updated licensed threat corpora.
- Single-instance SQLite is used for optional auth/history; horizontal scaling requires PostgreSQL/Redis.
- Windows Application Control policies may block compiled `scikit-learn` DLLs locally; use Docker or Ubuntu CI for ML training/inference.
- External threat-intelligence lookups are optional and disabled by default; offline/unavailable responses never prove safety.
