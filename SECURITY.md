# Security Policy

## Scope
This repository is an **educational prototype** — not production-certified fraud detection or autonomous security software.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue containing exploit payloads, credentials, or sensitive personal data. Instead:

1. Use GitHub's **Private Vulnerability Reporting** (if enabled) or contact the repository owner privately via GitHub.
2. Include a clear description, affected file/endpoint, reproduction steps using safe non-sensitive test data, and potential impact.

## Safe Testing Rules
- Never submit real passwords, OTPs, PINs, card numbers, or private emails/messages to any instance of this tool.
- Never fetch, open, or visit suspicious URLs submitted for analysis — treat URLs strictly as text data.
- Never commit `.env` files, API keys, datasets with personal data, or untrusted `.skops`/pickle model artifacts.

## Security Defaults
- `ENABLE_ML=false` (requires independent caller-side `URL_MODEL_SHA256` / `MESSAGE_MODEL_SHA256` pins and hardcoded `APPROVED_MODEL_TYPES` when enabled).
- `ENABLE_THREAT_INTEL=false` (`local_only` offline mode).
- `ENABLE_AUTH=false` (guest mode stores nothing; `/api/auth/*` and `/api/history` return `404`).
- `ALLOWED_ORIGINS=[]` (cross-origin requests denied by default).
