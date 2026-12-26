# AI Personal Security Assistant

A privacy-conscious starter application for analyzing suspicious URLs and messages.

## Current capabilities
- FastAPI backend with health and analysis endpoints.
- Transparent baseline URL and message risk heuristics.
- Simple browser UI for submitting a URL or message.
- Unit tests for the analysis service.
- Docker Compose setup for local development.

**Important:** This is an educational baseline, not a production security product. Heuristic results can be wrong. Never rely on this tool as the sole basis for deciding whether a link or message is safe. Do not submit passwords, OTPs, banking details, or other secrets.

## Requirements
- Python 3.11+
- Optional: Docker Desktop

## Run locally
```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000 in your browser.
API docs: http://127.0.0.1:8000/docs

## Run tests
```bash
cd backend
pytest
```

## Run with Docker
From the project root:
```bash
docker compose up --build
```
Then open http://localhost:8000.

## Repository layout
```text
backend/       FastAPI application and tests
frontend/      Static browser interface
docs/          Architecture and API notes
datasets/      Dataset documentation; no datasets included
ml-models/     Reserved for trained model artifacts and model cards
```

## Roadmap
1. Add validated datasets and a reproducible training pipeline.
2. Evaluate URL and message classifiers with precision, recall, F1 and false-positive analysis.
3. Add user accounts only after defining a privacy and threat model.
4. Add browser extension integration with explicit user consent.
5. Add audit logging and rate limiting before any public deployment.

## Security and privacy
- The baseline does not fetch or open submitted URLs.
- Submitted text is processed in memory and is not stored.
- Keep secrets in environment variables; never commit `.env`.
- Treat all detections as risk indicators, not proof of fraud.
