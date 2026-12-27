# Module 15 — Security Review

| Area | Control / Evidence | Status |
| :--- | :--- | :--- |
| Input validation | Pydantic strict schema (`content` length `1..10,000`, `content_type` enum), `RequestSizeLimitMiddleware` (`64 KiB` default, chunked-body protected). | Verified |
| XSS / DOM safety | Strict CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), zero `innerHTML`/`outerHTML`/`document.write` in `frontend/app.js`. | Verified |
| CSRF / cookies | `SameSite=Lax`, `HttpOnly`, configurable `COOKIE_SECURE=true` default, explicit CORS deny-by-default (no wildcard with credentials). | Verified |
| Auth & authorization | Disabled by default (`404` on `/api/auth/*` and `/api/history`); when enabled: salted `scrypt`, SHA-256 session tokens, dummy timing-safe verify, `WHERE user_id = ?`. | Verified |
| Rate limiting | Sliding-window limiter on `POST /api/analyze` (`30/min`) and `/api/auth/*` (`10/min`), proxy-aware via `TRUSTED_PROXY_HOPS`. | Verified |
| Information disclosure | Centralized safe exception handlers, `X-Request-ID` correlation, no stack traces/paths/SHA pins/trusted types in responses, zero secret hits across tracked files. | Verified |
| ML artifact security | Default-closed `ModelRegistry`, hardcoded `APPROVED_MODEL_TYPES`, independent caller SHA-256 pins, path-traversal & symlink-escape rejection, `ENABLE_ML=false` default. | Verified |
| Unsafe file handling | Datasets downloaded over HTTPS only with SHA-256 verification; zip extraction via `safe_extract_zip`; static files served only from `frontend/`. | Verified |
| Container security | Non-root `appuser` (UID `10001`), `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, `noexec,nosuid` `/tmp`, `HEALTHCHECK`, loopback bind `127.0.0.1:8000`. | Verified |
| Dependency hygiene | Clean inference venv (`requirements-inference.txt`, no `pandas`), `pip check` in CI, tracked-file secret scan. | Verified |

## Minor Findings Noted (Non-Blocking)
- `RequestSizeLimitMiddleware` runs outermost (before `RequestLoggingMiddleware`), so `HTTP 413` responses omit `X-Request-ID` while `200`/`422`/`429`/`500` include it.
- Legacy ML experiment scripts (`train_message.py`, `evaluate_reliability.py`, `module11_experiments.py`, `module12_sms_experiments.py`) still use deprecated `LogisticRegression(C=...)` (`FutureWarning` in sklearn 1.10).
- `StarletteDeprecationWarning` for `httpx` in `TestClient` (future upgrade to `httpx2`).
- GitHub Actions Node.js 20 deprecation notice (actions automatically run on Node.js 24).
