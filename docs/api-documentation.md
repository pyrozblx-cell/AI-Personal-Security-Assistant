# API Documentation

All endpoints are served under `/api`. Request bodies are validated with Pydantic and limited by `MAX_REQUEST_BODY_BYTES` (default `65536` bytes).

---

## Core Endpoints (Always Enabled)

### `GET /api/health`
Returns application status, version, and coarse non-sensitive subsystem availability.

```json
{
  "status": "ok",
  "version": "0.1.0",
  "ml_status": {
    "enabled": false,
    "url_model": "disabled",
    "message_model": "disabled"
  },
  "threat_intel_status": {
    "enabled": false,
    "provider": "disabled"
  }
}
```

Public model states are strictly `disabled | loaded | unavailable`. Filesystem paths, SHA-256 pins, API keys, trusted types, and internal exception strings are never exposed.

### `POST /api/analyze`
Rate-limited per client IP (`X-RateLimit-Limit` and `X-RateLimit-Remaining` headers returned; HTTP `429` when exceeded).

**Request:**
```json
{
  "content": "https://example.org",
  "content_type": "url"
}
```
- `content`: required string, 1–10,000 characters after trimming (blank input returns HTTP `422`).
- `content_type`: `"url"` or `"message"`.

**Response fields:**
- `risk_level`: `"low" | "medium" | "high"` (`0–19`, `20–49`, `50–100`)
- `score`: integer `0–100` (exact invariant: `score == heuristic_score + ml_applied_delta + floor_adjustment`)
- `heuristic_score`: deterministic rule-based baseline score (`0–100`)
- `analysis_mode`: `"heuristic_only" | "hybrid_partial_ml" | "hybrid_heuristic_ml"`
- `ml_signal`: independent states and raw benchmark-pattern scores for `url_model`, `message_model`, and `embedded_url_model` (plus separate `embedded_url_warning` when an embedded URL score is elevated; embedded URL scores are **never** added to message scores)
- `factors`: explainable factor list distinguishing `heuristic`, `ml`, `critical_floor`, and `ml_embedded_url_supporting` (`contribution: 0`)
- `model_version`: loaded version(s) (e.g., `"url-v1.0.0"`, `"msg-v1.0.0+url-v1.0.0"`) or `null`
- `threat_intel`: optional supplemental domain-intelligence object (present when `ENABLE_THREAT_INTEL=true` on URL analysis; never mutates `score`)
- `findings`: human-readable summary strings
- `disclaimer`: limitations note (explicitly states the score is **not** a probability of fraud)

---

## Optional Auth & Privacy-Safe History Endpoints (`ENABLE_AUTH=true`)

When `ENABLE_AUTH=false` (the default), these endpoints are not mounted (`404`) and the app operates purely in stateless guest mode.

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/register` | Public (rate-limited) | Creates user with salted `scrypt` password hash (`min 12 chars`); sets `HttpOnly; SameSite=Lax` cookie `psa_session`. |
| `POST` | `/api/auth/login` | Public (rate-limited) | Verifies credentials in constant time; returns identical `401 Invalid credentials.` for unknown users and wrong passwords. |
| `POST` | `/api/auth/logout` | Cookie / Bearer | Immediately revokes the session token hash in SQLite and clears the cookie. |
| `GET` | `/api/auth/me` | Required | Returns `{user_id, username, created_at_utc}`. |
| `GET` | `/api/history?limit=50` | Required | Lists only the authenticated user's history metadata (`content_sha256`, `content_length`, `risk_level`, `score`, `analysis_mode`, `findings_count`, timestamps). Raw URLs/messages are **never** stored. |
| `DELETE` | `/api/history/{item_id}` | Required | Deletes one item owned by the current user (`404` for foreign/missing IDs). |
| `DELETE` | `/api/history` | Required | Clears all history for the current user. |
