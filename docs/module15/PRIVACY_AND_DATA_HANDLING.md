# Module 15 — Privacy & Data Handling

## Guest Mode (Default: `ENABLE_AUTH=false`)
- Submitted URLs and messages are processed **strictly in memory** and discarded immediately after the HTTP response is sent.
- `/api/history` and `/api/auth/*` are **not mounted** (return `HTTP 404`) when `ENABLE_AUTH=false`.

## Logging & Secret Redaction
- Structured JSON logs (`backend/app/core/logging.py`) restrict attached fields to `_SAFE_EXTRA_FIELDS` (`request_id`, `method`, `path`, `status_code`, `duration_ms`, `content_type`, `content_length`, `risk_level`, `score`, `findings_count`, `analysis_mode`, `model_version`, `ml_status`, `error_type`, `retry_after`).
- Raw submitted URLs, message text, passwords, OTPs, cookies (`psa_session`), JWTs, API keys, and card-like digit sequences are never logged or are redacted via regex patterns.
- Error handlers (`backend/app/core/exceptions.py`) never return stack traces, internal filesystem paths, model hashes, or echoed user payloads.

## Optional User Accounts & History (`ENABLE_AUTH=true`)
- Passwords hashed with salted `hashlib.scrypt`; opaque session tokens hashed with SHA-256 before SQLite storage; `HttpOnly`, `SameSite=Lax` cookies (`Secure` controlled by `COOKIE_SECURE`).
- History stores **only privacy-safe metadata**: `content_type`, `content_sha256`, `content_length`, `risk_level`, `score`, `analysis_mode`, `findings_count`, `created_at_utc`, `expires_at_utc`. Raw URLs and message contents are **never** stored.
- Strict tenant isolation: every query enforces `WHERE user_id = ?`.
- Explicit retention & deletion: automatic expiry via `HISTORY_RETENTION_DAYS` (default `30`), per-user cap via `HISTORY_MAX_PER_USER` (default `200`), single-item `DELETE /api/history/{item_id}`, and bulk `DELETE /api/history`.

## External Threat Intelligence (`ENABLE_THREAT_INTEL=false` default)
- Offline local indicators only unless `ENABLE_THREAT_INTEL=true` and an external HTTPS provider (`virustotal` or `custom_json`) + API key are explicitly configured server-side.
- API keys are never sent to the frontend.

## Data-Entry Warning
Users should **never** paste passwords, OTPs, PINs, card numbers, banking credentials, or private personal data into the analyzer.
