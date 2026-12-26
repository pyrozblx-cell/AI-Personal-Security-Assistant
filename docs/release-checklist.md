# Security Controls, Testing & Release Checklist

## Implemented Security Controls
- **No URL fetching / execution:** Submitted URLs are parsed strictly offline (`tldextract` snapshot, stdlib `urlparse`/`ipaddress`).
- **Default-closed ML artifact loading:** `.skops` files require independent SHA-256 pins (`URL_MODEL_SHA256`, `MESSAGE_MODEL_SHA256`), schema validation, path-traversal/symlink rejection, and hardcoded `APPROVED_MODEL_TYPES` allowlists.
- **Hybrid safety invariants:** `ML_STANDALONE_CAP=48` blocks uncorroborated ML false positives from reaching `high`; critical heuristic floors (`dangerous_scheme=80`, `deceptive_userinfo=70`, `unicode_homograph=65`, `brand_impersonation=55`) cannot be suppressed by ML; embedded URL model scores never contribute to message scores.
- **API hardening:** Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, optional `HSTS`), explicit CORS allowlist, bounded body size middleware (handles chunked streams), sliding-window rate limiting, sanitized JSON exceptions, structured secret-redacting logging.
- **Optional threat intelligence:** Disabled by default; HTTPS-only provider URLs; SHA-256-keyed bounded TTL cache; rate-limited; unavailable/error states never claim safety.
- **Optional auth & history:** Disabled by default; salted `scrypt` password hashing; SHA-256-hashed opaque session tokens; `HttpOnly; SameSite=Lax; Secure` cookies; timing-safe login dummy hash; auth rate limiting; `WHERE user_id = ?` isolation; metadata-only history (SHA-256 content digest, retention purge).
- **Frontend XSS safety:** Zero `innerHTML`, `outerHTML`, or `document.write`; all API strings rendered via `textContent`.
- **Container hardening:** Non-root `appuser` (`uid 10001`), read-only filesystem, `cap_drop: ALL`, `no-new-privileges:true`, `noexec,nosuid` `/tmp`, `STOPSIGNAL SIGTERM`, `HEALTHCHECK`.

## Testing Commands
```bash
# Backend test suite
cd backend
python -m pytest -v -rs

# Lint
python -m ruff check app tests

# Frontend JS syntax
node --check ../frontend/app.js
```

## Release Checklist
- [x] Modules 1–9 implemented and committed in small reviewable commits.
- [x] Zero `.env`, secrets, raw datasets, venvs, or `.skops` binaries tracked in Git.
- [x] `.env.example` documents every `Settings` environment variable (verified by `test_deployment_config.py`).
- [x] Module 6 independent reliability evaluation (`realistic-eval-v1.0.0`) documents shortcut causes, per-category metrics, FPR/FNR, and limitations.
- [x] Clean inference-only venv (`requirements-inference.txt`, no `pandas`) verified loading real `.skops` artifacts and serving live `ENABLE_ML=true` HTTP requests.
- [x] Docker non-root build, read-only runtime smoke test, `pip check`, and tracked-file secret scan enforced in CI.
- [ ] **Not production-certified:** See Known Limitations in `README.md` before any public deployment.
