# Architecture — AI Personal Security Assistant

This diagram reflects the **actual** repository implementation (`backend/app/`, `frontend/`, `Dockerfile`, `.github/workflows/ml-validation.yml`).

```mermaid
flowchart TD
    User["User Browser / API Client"] -->|"HTTPS / HTTP (127.0.0.1:8000)"| MW["ASGI & HTTP Middleware<br/>RequestSizeLimit · CORS · RequestLogging · SecurityHeaders"]
    MW --> Static["Static Frontend (frontend/)<br/>index.html · styles.css · app.js (textContent only)"]
    MW --> API["FastAPI Routers<br/>routes.py (/api/health, /api/analyze)<br/>auth_routes.py (mounted only if ENABLE_AUTH=true)"]

    API --> RL["SlidingWindowRateLimiter<br/>(TRUSTED_PROXY_HOPS-aware)"]
    API --> Analyzer["services/analyzer.py"]

    Analyzer --> URLH["services/url_analyzer.py<br/>PSL, IP/IPv6, IDN/punycode,<br/>homograph, brand/leet, schemes"]
    Analyzer --> MSGH["services/message_analyzer.py<br/>word-boundary rules +<br/>extract_urls (max 5)"]
    MSGH --> URLH

    Analyzer -->|"ENABLE_ML=true only"| Inf["services/inference.py<br/>offline only"]
    Inf --> Reg["ml/registry.py (load-once lifespan)<br/>default-closed APPROVED_MODEL_TYPES<br/>+ independent SHA-256 env pins"]
    Reg --> Artifacts["ml-models/<br/>url-classification/model.skops (url-v1.0.0)<br/>scam-detection/model.skops (msg-v1.0.0)"]

    URLH --> Fusion["services/hybrid_scorer.py<br/>ML_STANDALONE_CAP=48 · overlap discount<br/>HTTP-only cap=8 · critical floors<br/>embedded URL score isolated"]
    MSGH --> Fusion
    Inf --> Fusion

    API -->|"ENABLE_THREAT_INTEL=true"| TI["services/threat_intel.py<br/>local_only / optional HTTPS provider<br/>SHA-256 TTL cache + rate limit"]
    API -->|"ENABLE_AUTH=true"| DB["core/storage.py (SQLite)<br/>scrypt users · SHA-256 sessions<br/>digest-only history (WHERE user_id=?)"]
    API --> Log["core/logging.py<br/>structured JSON · allowlisted fields<br/>secret/OTP/PII redaction"]
```

## Component Summary
- **Frontend (`frontend/`):** Static HTML/CSS/JS with zero build step and zero unsafe DOM sinks (`textContent`/`createElement` only). Includes educational safety banner, safe built-in examples, live char counter, 15s `AbortController` timeout, `X-Request-ID` error correlation, and responsive accessible styling.
- **Backend (`backend/app/`):**
  - `main.py`: `create_app()` factory creating one `ModelRegistry`, `ThreatIntelService`, and optional `AuthHistoryStore` per app instance; loads models once during FastAPI `lifespan`.
  - `core/`: Pydantic `Settings`, `RequestSizeLimitMiddleware`, `SecurityHeadersMiddleware` (strict CSP), `RequestLoggingMiddleware`, `SlidingWindowRateLimiter`, centralized `exceptions.py`, secret-redacting `JsonFormatter`, `auth.py` (`scrypt`), and `storage.py` (SQLite).
  - `services/`: deterministic `url_analyzer.py` and `message_analyzer.py`, `hybrid_scorer.py`, offline `inference.py`, `threat_intel.py`.
  - `ml/`: default-closed `approved_types.py`, `artifacts.py`, `registry.py`, feature extractors (`features.py`, `features_v2.py`), isolated experimental `unicode_norm.py`, reproducible training/eval scripts (`train_*.py`, `module11..14_*.py`), and `verify_*.py`.
- **Docker:** Non-root `appuser` (UID `10001`), optional `INSTALL_ML_INFERENCE=true` build arg, `HEALTHCHECK`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, `noexec,nosuid` `/tmp`, loopback port binding.
- **CI (`.github/workflows/ml-validation.yml`):** Ubuntu Python 3.12 pipeline running dataset downloads & SHA-256 checks, model training & verification, Modules 6/11/12/13/14 evaluations, clean inference-only venv (`requirements-inference.txt`, no `pandas`), live `ENABLE_ML=true` E2E API test, Node DOM safety test, full `pytest` (`skipped=0` enforced), Ruff, `node --check`, `pip check`, tracked-file secret scan, and Docker smoke test.
