# Screenshots Status & Local Capture Instructions

No screenshots are committed yet because a headless browser (`chrome`, `msedge`, `chromium`, or `playwright`) was not available in the build environment.

In accordance with repository quality rules, **no mockups, synthetic renders, or fake screenshots** are included.

## Required Screenshots (Capture Locally Against Real Running App)

Start the app in development mode:

```bash
cd backend
APP_ENV=development python -m uvicorn app.main:app --port 8000
```

Save actual browser captures in this directory (`docs/module16/assets/`):

1. `01-main-screen.png` — Main dashboard at `http://127.0.0.1:8000` showing the educational safety banner, URL/message selector, safe example buttons, and empty state.
2. `02-url-analysis-example.png` — Result of clicking the safe suspicious URL example (`https://paypal-security-update.example/signin`).
3. `03-sms-analysis-example.png` — Result of analyzing a safe synthetic suspicious SMS message.
4. `04-risk-explanation.png` — Close-up of the `0–100` risk meter, heuristic vs. ML factor breakdown, and `X-Request-ID` / analysis mode display.
5. `05-limitations-and-privacy.png` — Known Limitations panel showing the measured `70.6%` transactional SMS FPR and `87.5%` modern phishing FNR, plus privacy warnings.
6. `06-api-docs.png` — Local OpenAPI interface at `http://127.0.0.1:8000/docs` (available when `APP_ENV=development`).

Once captured, reference them from the root `README.md` with descriptive captions.
