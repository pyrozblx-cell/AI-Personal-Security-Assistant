# Deployment & Operations Guide

## Local Development (Heuristic-Only, Default)
```bash
cd backend
uv venv --python 3.12 .venv
# Activate venv (Linux/macOS: source .venv/bin/activate | Windows: .\.venv\Scripts\activate)
uv pip install -r requirements-dev.txt
python -m uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000` (health check: `http://127.0.0.1:8000/api/health`).

## Running with Real ML Models Enabled
1. Obtain trained `.skops` artifacts from the GitHub Actions workflow artifacts (`url-classification-artifacts` and `scam-detection-artifacts`) and place them under:
   - `ml-models/url-classification/{model.skops,metadata.json}`
   - `ml-models/scam-detection/{model.skops,metadata.json}`
2. Install pinned inference-only dependencies (no `pandas`):
   ```bash
   pip install -r backend/requirements-inference.txt
   ```
3. Compute **independent** SHA-256 pins (from the CI checksum record or `sha256sum`, never blindly copied from an untrusted `metadata.json`):
   ```bash
   export ENABLE_ML=true
   export ML_MODELS_DIR=/path/to/ml-models
   export URL_MODEL_SHA256=<64-char-hex-sha256>
   export MESSAGE_MODEL_SHA256=<64-char-hex-sha256>
   ```
4. Start Uvicorn: `python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log`.

> Note: On Windows hosts with strict Application Control policies blocking compiled `scikit-learn` DLLs, run ML training/inference inside Linux containers or Ubuntu CI.

## Docker & Docker Compose
Build heuristic-only image (default):
```bash
docker build -t ai-security-assistant .
```
Build ML-inference image (includes pinned `numpy==2.5.5`, `scikit-learn==1.10.0`, `skops==0.16.0`; **no `pandas`**):
```bash
docker build --build-arg INSTALL_ML_INFERENCE=true -t ai-security-assistant:ml .
```
Run via Compose (hardened non-root uid `10001`, read-only rootfs, `noexec,nosuid` `/tmp`, `cap_drop: ALL`, `no-new-privileges:true`, bound to `127.0.0.1:8000`):
```bash
cp .env.example .env
# Edit .env with your settings (never commit .env)
docker compose up --build -d
```

## Hosting Platform Recommendations
- Deploy behind a TLS-terminating reverse proxy (e.g., Caddy, Nginx, Fly.io, Render, Cloud Run, or Kubernetes Ingress) with `APP_ENV=production`, `ENABLE_HSTS=true`, `COOKIE_SECURE=true`, and exact `TRUSTED_PROXY_HOPS`.
- Supply `THREAT_INTEL_API_KEY`, `URL_MODEL_SHA256`, and `MESSAGE_MODEL_SHA256` via the platform's secret manager.
- If `ENABLE_AUTH=true`, mount a persistent writable volume for `AUTH_DB_PATH` (note: SQLite is intended for single-instance deployments; migrate to PostgreSQL for horizontal scaling).
- Do not expose publicly without configuring `ALLOWED_ORIGINS`, TLS, and monitoring alerts on `/api/health` and HTTP `429`/`5xx` rates.
