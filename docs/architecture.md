# Architecture

## High-Level Flow
```text
Browser (frontend/app.js — safe DOM / textContent only)
    │  POST /api/analyze  (JSON, bounded body size, rate-limited)
    ▼
FastAPI (backend/app/main.py — create_app factory + lifespan)
    ├─ Security middleware: SecurityHeadersMiddleware, RequestLoggingMiddleware,
    │  optional CORSMiddleware, RequestSizeLimitMiddleware
    ├─ Deterministic Heuristics (always run; offline)
    │   ├─ url_analyzer.py (scheme checks, IP/obfuscated IP, IDN/punycode/homograph,
    │   │  PSL brand impersonation + leet tokens, userinfo, shorteners)
    │   └─ message_analyzer.py (URL extraction up to 5 links, word-boundary cues)
    ├─ Optional ML Inference (ENABLE_ML=false by default; load-once ModelRegistry)
    │   ├─ approved_types.py (default-closed trusted-type allowlists)
    │   ├─ artifacts.py (SHA-256 + metadata + approved-type verification)
    │   ├─ registry.py (independent URL & message loading, traversal/symlink blocking)
    │   └─ inference.py (offline feature extraction, positive_class_index check, fallback)
    ├─ Bounded Explainable Hybrid Scorer (hybrid_scorer.py)
    │   ├─ Overlap discounting, dead zone (0.35), standalone cap (48), HTTP-only guard (8)
    │   ├─ Critical heuristic floors (dangerous_scheme 80, deceptive_userinfo 70,
    │   │  unicode_homograph 65, brand_impersonation 55)
    │   └─ Separate embedded URL supporting signal (never added to message score)
    ├─ Optional Threat Intelligence (ENABLE_THREAT_INTEL=false by default)
    │   └─ threat_intel.py (offline typosquatting/entropy/shortener indicators +
    │      optional HTTPS-only VirusTotal / custom JSON providers with SHA-256 TTL cache)
    └─ Optional Auth & History (ENABLE_AUTH=false by default)
        ├─ auth.py (salted scrypt hashing, SHA-256-hashed opaque sessions)
        ├─ storage.py (parameterized SQLite, strict user_id scoping, retention purge)
        └─ auth_routes.py (register/login/logout/me, user-isolated history CRUD)
```

## Key Trust Boundaries
- Submitted URLs and messages are untrusted input and are **never** fetched, resolved, opened, or executed.
- Model artifacts (`.skops`) are untrusted unless verified against **caller-supplied** `URL_MODEL_SHA256` / `MESSAGE_MODEL_SHA256` pins and hardcoded `APPROVED_MODEL_TYPES`. Metadata cannot authorize its own types.
- External threat-intelligence providers require explicit opt-in, HTTPS base URLs, timeouts, caching, and rate limits. Unavailable or clean external results are never treated as proof that a domain is safe.
- Guest mode stores nothing. When `ENABLE_AUTH=true`, analysis history records only metadata and a SHA-256 digest of the content — never raw URLs or message bodies.
- Structured JSON logs strictly allowlist metadata fields and redact secrets, tokens, cookies, passwords, OTPs, JWTs, API keys, and card-like numbers.
