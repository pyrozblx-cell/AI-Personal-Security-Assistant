# API Examples (Verified Against Local Runtime)

All JSON responses below were captured directly from `app.main:create_app()` with default settings (`ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`).

Interactive OpenAPI documentation is available locally at `http://127.0.0.1:8000/docs` when `APP_ENV=development` (disabled in `APP_ENV=production`).

---

## 1. Health Check — `GET /api/health`

```bash
curl -s http://127.0.0.1:8000/api/health
```

Response (`200 OK`):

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

---

## 2. Suspicious URL Analysis — `POST /api/analyze`

```bash
curl -s -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"content":"https://paypal-security-update.example/signin","content_type":"url"}'
```

Response (`200 OK`):

```json
{
  "risk_level": "high",
  "score": 55,
  "heuristic_score": 55,
  "analysis_mode": "heuristic_only",
  "factors": [
    {
      "code": "brand_impersonation",
      "source": "heuristic",
      "severity": "critical",
      "weight": 55,
      "contribution": 55,
      "critical_floor": true
    }
  ]
}
```

*(Note: additional explanatory fields such as `summary`, `findings`, `ml_signal`, and `threat_intel` are returned by the full endpoint schema — see `/docs` when running in `APP_ENV=development`.)*

---

## 3. Suspicious Message Analysis — `POST /api/analyze`

```bash
curl -s -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"content":"URGENT! Share your verification code immediately or your account will be suspended.","content_type":"message"}'
```

Response (`200 OK`):

```json
{
  "risk_level": "high",
  "score": 55,
  "heuristic_score": 55,
  "analysis_mode": "heuristic_only",
  "factors": [
    {
      "code": "otp_mention",
      "weight": 30
    },
    {
      "code": "urgency_pressure",
      "weight": 25
    }
  ]
}
```

---

## 4. Validation Error — Blank Input (`HTTP 422`)

```bash
curl -i -s -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"content":"   ","content_type":"url"}'
```

Response (`422 Unprocessable Entity`):

```json
{
  "detail": [
    {
      "type": "value_error",
      "loc": ["body", "content"],
      "msg": "Value error, Content cannot be blank."
    }
  ]
}
```

---

## 5. Rate Limit Exceeded (`HTTP 429`)

Tested with `rate_limit_requests=2`:

```json
{
  "detail": "Rate limit exceeded. Please try again later."
}
```

Default rate limiting uses a sliding window per client identifier (`TRUSTED_PROXY_HOPS` controls proxy header handling).

---

## 6. Optional Auth & History Routes (`ENABLE_AUTH=true` Only)

When `ENABLE_AUTH=false` (default), these routes are **not mounted** so the guest surface stays minimal:

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/auth/register` | Create user account (salted `scrypt`, sets `HttpOnly; SameSite=Lax` cookie) |
| `POST` | `/api/auth/login` | Authenticate user (timing-safe dummy verification for unknown users) |
| `POST` | `/api/auth/logout` | Invalidate opaque session token and clear cookie |
| `GET` | `/api/auth/me` | Return authenticated user profile |
| `GET` | `/api/history?limit=50` | List user-scoped analysis history (SHA-256 digests only, never raw content) |
| `DELETE` | `/api/history/{item_id}` | Delete one history entry owned by the authenticated user |
| `DELETE` | `/api/history` | Clear all history entries for the authenticated user |

Never enter real passwords, OTPs, banking credentials, or private personal data when testing the analyzer.
