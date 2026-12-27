# Screenshots (Captured Against Real Local Runtime)

The five application screenshots below were captured against the live FastAPI backend (`APP_ENV=development`, `ENABLE_ML=false`) using headless Google Chrome (`159.0.8154.113`, `2x` DPR). No mockups, synthetic renders, or fake screenshots are included.

| File | Description | Status |
| :--- | :--- | :--- |
| `01-main-screen.png` | Main dashboard showing the educational safety banner, URL/message selector, safe example buttons, and empty form state | Captured |
| `02-url-analysis-example.png` | Result of clicking the built-in **Lookalike URL** example (`https://paypal-security-update.example/signin`) → `HIGH` (`55/100`, `brand_impersonation`, `CRITICAL FLOOR`) | Captured |
| `03-sms-analysis-example.png` | Result of clicking the built-in **Urgency / OTP lure** SMS example → `HIGH` (`55/100`, `otp_mention` + `urgency_pressure`) | Captured |
| `04-risk-explanation.png` | Close-up of the `#result` card showing the `0–100` risk meter, heuristic vs. ML status chips, factor breakdown, and disclaimer | Captured |
| `05-limitations-and-privacy.png` | Known Limitations & Privacy panel displaying the measured `70.6%` transactional SMS FPR and `87.5%` modern phishing FNR | Captured |
| `06-api-docs.png` | Interactive Swagger UI at `/docs` | **Pending** (see note below) |

## Why `06-api-docs.png` Is Pending

FastAPI's default `/docs` endpoint returns `HTTP 200`, but loads Swagger UI scripts and stylesheets from `cdn.jsdelivr.net`. The backend's strict Content-Security-Policy intentionally blocks external scripts/styles:

```text
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'
```

We intentionally did **not** weaken the CSP to capture a screenshot. Local OpenAPI schema JSON is available offline at `http://127.0.0.1:8000/openapi.json` when `APP_ENV=development`.
