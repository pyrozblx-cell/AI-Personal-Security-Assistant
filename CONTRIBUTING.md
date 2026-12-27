# Contributing Guidelines

Thank you for contributing to **AI Personal Security Assistant**.

## Development Setup
```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate | Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m uvicorn app.main:app --reload --port 8000
```

## Required Checks Before Opening a Pull Request
```bash
cd backend
python -m pytest -v -rs
python -m ruff check app tests
node --check ../frontend/app.js
```

## Core Rules
1. **Never commit secrets, `.env` files, raw datasets, or trained `.skops`/`.pkl`/`.joblib` binaries.**
2. **Never weaken security controls:** keep `APPROVED_MODEL_TYPES` default-closed, preserve SHA-256 verification, keep CSP/rate limits/size limits intact, and never use `innerHTML`/`outerHTML`/`document.write` in `frontend/app.js`.
3. **Never promote ML models without evidence:** all pre-declared independent validation gates must pass on Ubuntu CI before changing `MODEL_SPEC` in `backend/app/ml/registry.py`.
4. **Never fabricate metrics, licenses, screenshots, or test results.**
5. Keep changes minimal, focused, and accompanied by unit/regression tests.
