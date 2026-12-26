# AI Personal Security Assistant

A privacy-conscious cybersecurity web application and offline machine-learning pipeline for analyzing suspicious URLs and messages.

> **Project status:** Modules 1–4 are complete (baseline app & fixes, hardened heuristic engine v2, secure backend architecture, and reproducible offline ML pipeline verified in Ubuntu GitHub Actions). **This is not yet a production security product.**
>
> **Important:** The trained ML classifiers are currently **evaluated offline only and are NOT integrated into the live FastAPI API** (scheduled for Module 5). Live API requests use the Module 2 deterministic heuristic engine. Do not rely on this tool as the sole basis for deciding whether a link or message is safe, and never submit passwords, OTPs, banking details, or other secrets.

---

## 1. Current Capabilities

- **Live Web App & API (Modules 1–3):**
  - FastAPI backend with `GET /api/health`, `POST /api/analyze`, and static frontend serving (`/`, `/static/*`).
  - Hardened offline heuristic analyzer (`url_analyzer.py`, `message_analyzer.py`) with weighted, deduplicated risk scoring (`0–100`, `low` / `medium` / `high`).
  - Static browser UI with inline HTTP `422` and non-JSON error handling (no `innerHTML` sinks).
  - Centralized `pydantic-settings` configuration, strict security headers (conditional HTTPS-only HSTS), proxy-safe sliding-window rate limiting, pure ASGI request-body size limits, structured PII-safe JSON logging with secret redaction, centralized exception handlers, and deny-by-default CORS.
  - Hardened non-root `Dockerfile`, read-only `docker-compose.yml`, and `.dockerignore`.
- **Offline ML Pipeline (Module 4 — not yet served by FastAPI):**
  - Reproducible dataset downloader with HTTPS enforcement, Zip-Slip/symlink protection, and SHA-256 provenance tracking.
  - Offline lexical/structural phishing URL classifier (`url-v1.0.0`, `hist_gradient_boosting`).
  - TF-IDF scam/spam message classifier (`msg-v1.0.0`, `tfidf_linear_svc_calibrated`).
  - Safe `.skops` model serialization with SHA-256 integrity checks, strict `metadata.json` schema validation, and explicit caller-side trusted-type allowlisting.
  - Automated Ubuntu GitHub Actions CI workflow (`.github/workflows/ml-validation.yml`).

---

## 2. Architecture & Folder Structure

```text
.
├── .github/workflows/
│   └── ml-validation.yml       # Ubuntu Python 3.12 training, artifact verification, pytest, Ruff, JS checks
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── routes.py       # /api/health and rate-limited /api/analyze (heuristic engine only)
│   │   ├── core/
│   │   │   ├── config.py       # Centralized pydantic-settings config
│   │   │   ├── exceptions.py   # Safe 422/429/500 handlers (no raw input echo or stack traces)
│   │   │   ├── logging.py      # Structured JSON logging with secret redaction
│   │   │   ├── middleware.py   # RequestSizeLimit, RequestLogging, SecurityHeaders (CSP/HSTS)
│   │   │   └── rate_limit.py   # Memory-bounded, proxy-safe sliding-window limiter
│   │   ├── ml/
│   │   │   ├── artifacts.py    # Safe skops save/load with SHA-256 & approved_types enforcement
│   │   │   ├── data_prep.py    # Cleaning, canonical dedup, label maps, StratifiedGroupKFold splits
│   │   │   ├── download_datasets.py  # Official UCI HTTPS downloader + provenance writer
│   │   │   ├── evaluation.py   # Binary metrics (accuracy, P/R/F1, ROC-AUC, PR-AUC, CM, FPR/FNR)
│   │   │   ├── features.py     # 22 offline URL features + stateless message preprocessor
│   │   │   ├── train_message.py      # SMS candidate comparison, evaluation, model card generation
│   │   │   ├── train_url.py          # URL candidate comparison, HTTPS ablations, model card
│   │   │   └── verify_artifacts.py   # Fail-fast dataset, isolation, and artifact verifier
│   │   ├── services/
│   │   │   ├── analyzer.py           # Deduplicated weighted scoring orchestrator
│   │   │   ├── findings.py           # Finding(code, weight, message) dataclass
│   │   │   ├── message_analyzer.py   # Word-boundary rules & embedded URL extraction
│   │   │   └── url_analyzer.py       # Offline URL/IP/IDN/homograph/PSL/brand/shortener rules
│   │   ├── main.py             # create_app() factory & FRONTEND_DIR resolution
│   │   └── schemas.py          # Pydantic request/response schemas
│   ├── tests/
│   │   ├── test_analyzer.py    # Baseline & malformed-URL analyzer tests
│   │   ├── test_api.py         # FastAPI TestClient & FRONTEND_DIR layout tests
│   │   ├── test_engine_v2.py   # Hardened heuristic v2 detection & false-positive tests
│   │   ├── test_ml_pipeline.py # Data prep, leakage, features, skops security tests
│   │   └── test_security.py    # Headers, HSTS, rate limit, body limit, CORS, log redaction
│   ├── pyproject.toml          # pytest and ruff configuration
│   ├── requirements.txt        # Runtime dependencies (lean)
│   ├── requirements-dev.txt    # Test & lint dependencies
│   └── requirements-ml.txt     # Offline ML training dependencies
├── datasets/
│   ├── provenance/             # Tracked SHA-256 provenance JSON (raw files are gitignored)
│   └── README.md               # Dataset policy & sources
├── docs/                       # Architecture and API notes
├── frontend/                   # Static HTML/CSS/JS UI
├── ml-models/                  # Reserved for model cards & local artifacts (.skops gitignored)
├── Dockerfile                  # Non-root python:3.12-slim container with HEALTHCHECK
├── docker-compose.yml          # Read-only root FS, cap_drop ALL, no-new-privileges
├── .dockerignore
└── .env.example
```

---

## 3. FastAPI Backend & Heuristic Detection (Live API)

The live API currently runs **only** the deterministic, offline heuristic engine (no URL fetching, no database persistence, no ML inference):

- **Endpoints:**
  - `GET /` — serves `frontend/index.html` (auto-resolved for local, Docker, or `FRONTEND_DIR` override).
  - `GET /api/health` — returns `{"status": "ok", "version": "0.1.0"}` (exempt from rate limits).
  - `POST /api/analyze` — accepts `{"content": "...", "content_type": "url" | "message"}` (`1–10,000` chars) and returns `{"risk_level": "low" | "medium" | "high", "score": 0..100, "findings": [...], "disclaimer": "..."}`.
- **Heuristic Engine v2 highlights:**
  - Safe URL parsing (malformed URLs, invalid ports, invalid IPv6 brackets, whitespace/control chars return structured findings instead of HTTP `500`).
  - IPv4, IPv6 (`ipaddress`), and obfuscated integer/hex/octal IPv4 detection.
  - Authority userinfo (`user@host`) and brand-in-userinfo (`paypal.com@evil.example`) checks.
  - Punycode decoding, raw Unicode validation, mixed-script (Latin + Cyrillic/Greek/Armenian) homograph detection, and pure-Cyrillic brand lookalike detection.
  - Offline Public Suffix List (`tldextract` bundled snapshot, `cache_dir=None`) for official brand verification (e.g., `google.co.uk` and `paypal.microsoft.com` allowed; `evilpaypal.com`, `paypal.com.evil.example`, `paypa1.com` flagged) and subdomain-aware URL shortener detection (`www.bit.ly`, `go.tinyurl.com`).
  - Dangerous scheme detection (`javascript:`, `vbscript:`, `data:`, `file:`, `blob:`, `about:`, including tab/newline obfuscation) and unsupported scheme warnings.
  - Word-boundary, intent-grouped message rules (no `"footprint"` → OTP false positives; zero duplicate scoring) plus safe embedded-URL extraction (excluding email addresses including subdomain emails like `john.doe@sub.example.org`) and analysis via `analyze_url()`.
- **Backend security controls:**
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, strict `Content-Security-Policy` (`default-src 'self'`), `X-Request-ID`, and conditional `Strict-Transport-Security` (only when `ENABLE_HSTS=true` and request is HTTPS).
  - Configurable sliding-window rate limiter on `POST /api/analyze` (default `30` req / `60s`, returns `429` with `Retry-After` and `X-RateLimit-*` headers). `X-Forwarded-For` is ignored unless `TRUSTED_PROXY_HOPS > 0`.
  - Pure ASGI body size limit (default `65,536` bytes; checks both `Content-Length` and streamed bytes, returns `413`).
  - CORS denied by default (`ALLOWED_ORIGINS=[]`); rejects `ALLOWED_ORIGINS=["*"]` with `ALLOW_CREDENTIALS=true`.
  - OpenAPI `/docs` and `/openapi.json` disabled automatically when `APP_ENV=production`.
  - Structured JSON logs record only metadata (`content_type`, `content_length`, `risk_level`, `score`, `findings_count`, latency) — never raw submitted URLs or message contents.
  - Validation `422` errors omit raw `input` echo; unhandled `500` errors return only a generic message and `request_id`.

---

## 4. Datasets, Cleaning & Leakage Prevention

Raw archives are downloaded via HTTPS into gitignored `datasets/raw/`. Provenance records with SHA-256 checksums are tracked in `datasets/provenance/`.

| Dataset | Official Source | License | Archive SHA-256 | Raw → Cleaned Rows | Dropped |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **UCI PhiUSIIL Phishing URL Dataset** (`phiusiil_urls`, Prasad & Chandra, 2024) | [UCI #967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | CC BY 4.0 | `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a` | `235,795` → `234,684` (`134,849` legit / `99,835` phishing) | `4` corrupt, `1,107` canonical duplicates |
| **UCI SMS Spam Collection** (`sms_spam`, Almeida & Hidalgo, 2011) | [UCI #228](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` | `5,572` → `5,157` (`4,515` legit / `642` spam) | `415` normalized duplicates |

- **Canonical label mapping (explicit, verified empirically):**
  - `phiusiil_urls`: original `1` (legitimate) → `0`, original `0` (phishing) → `1`. Only the raw `URL` and `label` columns are used; webpage HTML/source-code columns are excluded to stay strictly offline.
  - `sms_spam`: `ham` → `0`, `spam` → `1`.
- **Leakage prevention & deterministic splits (`StratifiedGroupKFold`, seed `42`):**
  - **URLs** grouped by registered domain (`eTLD+1`): `150,197` train / `37,550` val / `46,937` test (`0` domain-group overlaps and `0` canonical URL overlaps across all split pairs).
  - **Messages** grouped by masked-template hash (URLs/digits stripped): `3,300` train / `826` val / `1,031` test (`0` template-group overlaps and `0` normalized-text overlaps across all split pairs).
  - **Preprocessing isolation:** `TfidfVectorizer` is fit strictly on the training split (`7,977` terms; `0` of `850` test-only alpha tokens leaked into the vocabulary).

---

## 5. Offline ML Classifiers & Benchmark Results

> **Benchmark disclaimer:** The figures below are offline held-out test metrics on the specific UCI datasets listed above, produced by Ubuntu GitHub Actions run [`51958517814`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/51958517814) (Python `3.12.16`). They are **not** guaranteed real-world detection accuracy and are **not** yet served by the FastAPI API.

### A. Phishing URL Classifier (`url-v1.0.0`, offline only)

Uses **22 lexical/structural features** computed without network access: `url_length`, `hostname_length`, `path_length`, `query_length`, `num_subdomains`, `num_dots`, `num_digits`, `digit_ratio`, `num_hyphens`, `num_slashes`, `num_special_chars`, `has_at_symbol`, `is_https`, `is_ip_address`, `is_punycode_or_non_ascii`, `is_url_shortener`, `has_suspicious_tld`, `has_unusual_port`, `num_query_params`, `has_suspicious_keyword`, `has_non_official_brand_token`, `hostname_entropy`.

**Validation comparison (`37,550` rows):**

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `logistic_regression` | `0.9958` | `0.9991` | `0.9909` | `0.9950` | `0.9965` | `0.9975` |
| `random_forest` | `0.9965` | `0.9981` | `0.9936` | `0.9959` | `0.9983` | `0.9987` |
| **`hist_gradient_boosting`** *(selected)* | `0.9967` | `0.9984` | `0.9937` | `0.9961` | `0.9983` | `0.9987` |

**Held-out test benchmark (`46,937` rows):**
- Accuracy `0.9967` · Precision `0.9985` · Recall `0.9937` · **F1 `0.9961`** · ROC-AUC `0.9983` · PR-AUC `0.9987`
- FPR `0.0011` · FNR `0.0063` · Confusion matrix: `TN=26,941`, `FP=29`, `FN=125`, `TP=19,842`
- **HTTPS shortcut bias diagnostics:** In the PhiUSIIL test split, `100%` of legitimate URLs (`26,970 / 26,970`) use HTTPS (`0` legitimate HTTP URLs). On the **HTTPS-only test subset**: F1 `0.9927`, Recall `0.9882`, `FP=29`, `FN=125`. Retrained **without `is_https`**: Test F1 `0.9946`, Precision `0.9957`, Recall `0.9935`, PR-AUC `0.9986`.

### B. Scam / Spam Message Classifier (`msg-v1.0.0`, offline only)

Preprocesses text via `app.ml.features.preprocess_message` (lowercasing; masking URLs → `__url__`, emails → `__email__`, currency → `__money__`, 4+ digit runs → `__num__`), followed by `TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20000, sublinear_tf=True)`.

**Validation comparison (`826` rows):**

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `tfidf_logreg` | `0.9867` | `1.0000` | `0.8932` | `0.9436` | `0.9922` | `0.9737` |
| `tfidf_multinomial_nb` | `0.9806` | `1.0000` | `0.8447` | `0.9158` | `0.9816` | `0.9528` |
| **`tfidf_linear_svc_calibrated`** *(selected)* | `0.9867` | `1.0000` | `0.8932` | `0.9436` | `0.9931` | `0.9751` |

**Held-out test benchmark (`1,031` rows):**
- Accuracy `0.9884` · Precision `0.9531` · Recall `0.9531` · **F1 `0.9531`** · ROC-AUC `0.9965` · PR-AUC `0.9890`
- FPR `0.0066` · FNR `0.0469` · Confusion matrix: `TN=897`, `FP=6`, `FN=6`, `TP=122`

---

## 6. Safe Model Serialization (`.skops`)

Models are serialized with **`skops`** (not raw `pickle` or `joblib`) and loaded exclusively through `app.ml.artifacts.load_model_artifact()`, which enforces:

1. **Strict `metadata.json` schema validation** (`artifact_sha256` must be a 64-character lowercase hex digest; `trusted_types` must be a list of non-empty strings).
2. **SHA-256 integrity verification** against `metadata.json` (and optional caller-pinned digest).
3. **No blind metadata trust:** Any untrusted type in the `.skops` graph must appear in **both** `metadata["trusted_types"]` **and** the caller's explicit `approved_types` allowlist (defaulting to empty `()`).

Reviewed caller-side allowlists in `app/ml/verify_artifacts.py`:
- `url-classification`: `sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor`
- `scam-detection`: `sklearn.calibration._CalibratedClassifier`, `sklearn.calibration._SigmoidCalibration`

Binary `.skops` artifacts are gitignored and produced/uploaded via GitHub Actions.

---

## 7. GitHub Actions Workflow

[`.github/workflows/ml-validation.yml`](.github/workflows/ml-validation.yml) runs on `ubuntu-latest` (Python `3.12`, Node `20`) on `push`/`pull_request` to `main` (affecting `backend/**`, `frontend/**`, or the workflow) and on manual `workflow_dispatch`:

1. Installs `backend/requirements-dev.txt` and `backend/requirements-ml.txt`.
2. Downloads both official UCI datasets (`python -m app.ml.download_datasets`).
3. Verifies SHA-256 hashes, `CC BY 4.0` licenses, label mappings, zero split overlap, split determinism, and TF-IDF isolation (`verify_artifacts --datasets-only`).
4. Runs `train_url` and `train_message` with candidate comparisons and ablations.
5. Verifies `.skops` artifacts, SHA-256 digests, explicit `approved_types`, `metadata.json`, `evaluation_report.json`, and `model_card.md` (`verify_artifacts --check-models`).
6. Runs `pytest -v -rs --junitxml=pytest-report.xml` and **fails if any test fails, errors, or is skipped**.
7. Runs `ruff check app tests` and `node --check frontend/app.js`.
8. Uploads `url-classification-artifacts`, `scam-detection-artifacts`, `dataset-provenance`, and `pytest-report` as workflow artifacts.

Latest verified run: [`51958517814`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/51958517814) — **all 16/16 steps passed**.

---

## 8. Local Installation & Execution

### Requirements
- Python `3.11+` (`3.12` recommended for ML compatibility)
- Optional: Docker Desktop, `uv`, Node.js `20+` (for `node --check`)

### Run the Web App & API Locally

```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 (API docs at http://127.0.0.1:8000/docs when `APP_ENV=development`; disabled automatically when `APP_ENV=production`).

Copy `.env.example` to `.env` to customize settings (`APP_ENV`, `LOG_LEVEL`, `ALLOWED_ORIGINS`, `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS`, `MAX_REQUEST_BODY_BYTES`, `TRUSTED_PROXY_HOPS`, `ENABLE_HSTS`).

### Run with Docker

```bash
docker compose up --build
```

Then open http://localhost:8000. *(Note: Docker build/run has not been executed in the Windows development environment where `docker` CLI was unavailable; test in your own Docker host before deploying.)*

### Run the Offline ML Pipeline

```bash
cd backend
pip install -r requirements-ml.txt
python -m app.ml.download_datasets
python -m app.ml.verify_artifacts --datasets-only
python -m app.ml.train_url
python -m app.ml.train_message
python -m app.ml.verify_artifacts --check-models
```

*(On Windows hosts with strict Application Control policies that block unsigned `scikit-learn` DLLs or `uv` trampoline wrappers, invoke Python modules directly via `python -m ...` or run the ML pipeline via Ubuntu GitHub Actions / Linux / WSL2 / Docker.)*

---

## 9. Testing & Verification

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -v -rs
python -m ruff check app tests
node --check ../frontend/app.js
```

**Verified result (Ubuntu GitHub Actions run [`51958517814`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/51958517814)):**
- **`pytest`:** `147 passed, 0 failed, 0 skipped` (`2.40s`, 2 non-blocking deprecation warnings: `httpx` → `httpx2` in `starlette.testclient`, and `LogisticRegression` `C` → `alpha` in `scikit-learn 1.10`).
- **Ruff:** `All checks passed!`
- **`node --check frontend/app.js`:** passed (exit `0`).

---

## 10. Known Limitations & Security Warnings

- **Not production-ready:** Intended for education, prototyping, and incremental engineering.
- **ML not yet integrated into the live API:** `POST /api/analyze` currently executes deterministic heuristics only.
- **Dataset bias & domain drift:**
  - **PhiUSIIL** has `0` legitimate HTTP URLs (`100%` of legitimate examples are HTTPS), creating potential false positives on legitimate non-HTTPS websites if `is_https` is weighted naively.
  - **UCI SMS Spam Collection** is from ~2011 English SMS traffic and mixes marketing spam with scams; it does not cover modern banking/UPI/crypto/WhatsApp/BEC phishing or non-English text.
- **No dynamic URL inspection (by design):** The service never fetches, resolves, or opens submitted URLs (avoiding SSRF risk). It cannot inspect redirect targets, shortener destinations, or live webpage content.
- **In-process rate limiting:** Suitable for single-worker deployments only; multi-worker or multi-replica deployments require a shared store (e.g., Redis).
- **No user authentication or persistence:** Intentionally omitted until accounts and a formal threat model are defined.
- **Never submit secrets:** Do not paste real passwords, OTPs, banking details, or private keys. Treat all scores as risk indicators, never proof of safety or fraud.

---

## 11. Development Roadmap

- [x] **Module 1:** Environment setup, bug fixes (Docker `FRONTEND_DIR`, malformed URLs), frontend `422`/non-JSON error handling, `TestClient` tests.
- [x] **Module 2:** Hardened offline heuristic engine v2 (IPv4/IPv6/obfuscated IP, IDN/homographs, PSL brand/shortener checks, dangerous schemes, embedded URL extraction, deduplicated weighted scoring).
- [x] **Module 3:** Secure backend architecture (centralized config, security headers, rate limiting, request-size limits, PII-safe structured logging, centralized errors, CORS, Docker hardening).
- [x] **Module 4:** Licensed UCI datasets, leakage-free grouped splits, offline URL & SMS ML pipelines, safe `.skops` artifact validation, Ubuntu GitHub Actions CI (`147 passed, 0 failed, 0 skipped`).
- [ ] **Module 5:** Hybrid inference & explainable risk scoring (optional artifact-backed ML + heuristic fallback, uncertainty/calibration, structured explanations).
- [ ] **Module 6:** Production-quality frontend UX (inline risk visualizations, structured factor breakdown, accessibility & CSP browser verification).
- [ ] **Module 7:** Ongoing CI/CD security checks (`bandit`, `pip-audit`, `mypy`), observability, adversarial testing, and threat modeling.
