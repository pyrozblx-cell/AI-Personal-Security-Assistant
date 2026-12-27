# Module 15 — Installation & Local Operation Guide

## Prerequisites
- Python **3.12** (recommended via `uv` or standard `python -m venv`)
- Node.js 20+ (optional, for JS syntax check)
- Docker & Docker Compose (optional, for containerized run)

## Clean Local Setup (Heuristics-Only Default)
```bash
git clone https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant.git
cd AI-Personal-Security-Assistant/backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```
*(Optional: copy `../.env.example` to `../.env` to customize settings; never commit `.env`.)*

## Start the Application
```bash
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000/` in your browser. Health check: `http://127.0.0.1:8000/api/health`.

## Optional ML Mode (`ENABLE_ML=true`)
> **Windows note:** Windows Application Control may block compiled `scikit-learn` DLLs. Run ML training/inference on Ubuntu Linux or inside Docker.
```bash
pip install -r requirements-inference.txt
export ENABLE_ML=true
export ML_MODELS_DIR=/path/to/ml-models
export URL_MODEL_SHA256=<64-hex-independent-pin>
export MESSAGE_MODEL_SHA256=<64-hex-independent-pin>
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Optional User Accounts & History (`ENABLE_AUTH=true`)
```bash
export ENABLE_AUTH=true
export AUTH_DB_PATH=/path/to/psa_auth.sqlite3
export COOKIE_SECURE=false   # ONLY for local HTTP; keep true behind HTTPS!
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Hardened Docker Run
```bash
docker compose up --build
```
Verify:
```bash
curl -sf http://127.0.0.1:8000/api/health
```

## Backup, Recovery & Rollback
- **Database backup (`ENABLE_AUTH=true`):** Stop the app (or use SQLite `.backup`) and copy `AUTH_DB_PATH` to encrypted backup storage. Contains only password hashes, session hashes, and SHA-256 analysis digests.
- **Rollback:** Check out the previous known-good Git commit or container image tag, restore `AUTH_DB_PATH` backup if schema changed, and verify `/api/health` and `POST /api/analyze`.
