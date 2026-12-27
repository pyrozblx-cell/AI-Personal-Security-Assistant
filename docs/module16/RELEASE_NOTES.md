# Release Notes — `v0.1.0`

**Release status:** Pre-1.0 educational security prototype (not certified production fraud detection).
**Version rationale:** Matches `APP_VERSION = "0.1.0"` in `backend/app/core/config.py`.

## Summary (Modules 1–16)

- **Foundation & Testing (Module 1):** Python 3.12 (`uv`), split dependencies, malformed URL handling, FastAPI `TestClient` suite, frontend error handling.
- **Hardened Heuristic Engine v2 (Module 2):** Offline PSL domain parsing, IPv4/IPv6 & obfuscated IP checks, IDN/punycode/mixed-script homograph detection, brand impersonation & leet-speak detection, userinfo deception, dangerous scheme bypass, shortener subdomains, embedded URL extraction (max 5), word-boundary cues, deduplicated weighted scoring.
- **Secure Backend Architecture (Module 3):** Pydantic Settings, security headers & CSP, explicit CORS allowlist, body size limits, sliding-window rate limiting, structured secret-redacting JSON logs, sanitized errors.
- **Reproducible ML Pipeline (Module 4):** Official CC BY 4.0 UCI datasets (`PhiUSIIL` & `SMS Spam Collection`), SHA-256 provenance, grouped leakage-free splits, `.skops` serialization with default-closed allowlists.
- **Hybrid Inference & UI (Module 5):** Load-once `ModelRegistry` with independent caller-side SHA-256 pins, offline `inference.py`, bounded explainable fusion (`ML_STANDALONE_CAP=48`, critical floors, separate embedded URL warnings), safe DOM frontend (`textContent` only).
- **Real-World Reliability & Modern SMS Research (Modules 6, 11–14):**
  - Independent evaluation benchmarks (`realistic-eval-v1.0.0`, Zenodo `10.5281/zenodo.25485809`, Mendeley overlap audit).
  - Non-destructive script-aware Unicode/homoglyph normalization & telemetry (`backend/app/ml/unicode_norm.py`) preserving legitimate Vietnamese, Arabic, Devanagari, and decomposed Latin text.
  - Leakage-verified evaluation framework (`compute_leakage_counts()`, threshold-matched `TPR@5%FPR` / `FPR@95%TPR`, Zenodo row reconciliation).
  - **Active runtime SMS model remains `msg-v1.0.0`** (`MODEL_PROMOTION_BLOCKED` — all 9 Module 14 candidates failed independent promotion gates).
- **Threat Intelligence & Optional Auth (Modules 7–8):** Optional disabled-by-default HTTPS threat-intel adapters with SHA-256-keyed TTL cache; optional disabled-by-default SQLite auth/history storing only SHA-256 content digests.
- **Hardening, Productization & Release Presentation (Modules 9–10, 15–16):** Non-root read-only Docker (`uid 10001`, `cap_drop: ALL`), accessible frontend with safety warnings and `AbortController` timeouts, `X-Request-ID` correlation, `SECURITY.md`, `CONTRIBUTING.md`, GitHub issue templates, architecture diagram, live-verified API examples, and zero-cost deployment comparison.

## Verification

- **Last full Ubuntu Python 3.12 CI run on code:** Run [`52142582990`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52142582990) — **success** (`434 passed, 0 failed, 0 skipped`, `Container UID=10001`, `DOCKER_SMOKE_TEST_OK`, `SECRETS_AND_HYGIENE_OK` across 112 tracked files).
- **Known limitation:** Docs-only commits (including Module 16 documentation and issue templates) do not re-trigger the path-filtered `ml-validation.yml` workflow.

## Security & Usage Warnings

- A low-risk result does **not** prove a URL or message is safe.
- A high-risk result does **not** prove fraud.
- Never enter real passwords, OTPs, banking credentials, or private personal data into the analyzer.
- Known measured SMS weakness (`msg-v1.0.0`): **70.6% FPR** on legitimate transactional SMS (Zenodo `25485809`) and **87.5% FNR** on modern phishing cues (`realistic-eval-v1.0.0`).

## Dataset Attributions

- **UCI PhiUSIIL Phishing URL Dataset (#967)** — CC BY 4.0
- **UCI SMS Spam Collection (#228)** — CC BY 4.0
- **Zenodo SMS Dataset (`10.5281/zenodo.25485809`)** — CC BY 4.0
- **`realistic-eval-v1.0.0`** — MIT (project-authored evaluation set)
