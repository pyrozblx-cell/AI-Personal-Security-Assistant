"""Module 15 release-engineering, privacy, UX safety contract, and failure-mode tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.registry import MESSAGE_MODEL_SPEC

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"


def test_disabled_auth_keeps_history_and_auth_endpoints_closed():
    app = create_app(Settings(enable_ml=False, enable_auth=False))
    client = TestClient(app)

    assert client.get("/api/health").status_code == 200
    assert client.get("/api/history").status_code == 404
    assert client.delete("/api/history").status_code == 404
    assert client.get("/api/auth/me").status_code == 404
    assert client.post("/api/auth/login", json={"username": "user", "password": "password123"}).status_code == 404


def test_enabled_auth_initializes_fresh_db_and_stores_digest_only(tmp_path):
    db_path = tmp_path / "fresh_psa.sqlite3"
    app = create_app(
        Settings(
            enable_ml=False,
            enable_auth=True,
            auth_db_path=str(db_path),
            cookie_secure=False,
            enable_history_saving=True,
            rate_limit_requests=50,
            auth_rate_limit_requests=20,
        )
    )
    with TestClient(app) as client:
        assert db_path.is_file()
        reg = client.post(
            "/api/auth/register",
            json={"username": "release_user", "password": "StrongPassword!123"},
        )
        assert reg.status_code == 201

        secret_canary = "DoNotStoreThisRawMessage_994411"
        analyze = client.post(
            "/api/analyze",
            json={"content": f"Check order 123 {secret_canary}", "content_type": "message"},
        )
        assert analyze.status_code == 200

        hist = client.get("/api/history")
        assert hist.status_code == 200
        items = hist.json()["items"]
        assert len(items) == 1
        assert len(items[0]["content_sha256"]) == 64
        assert secret_canary not in repr(items)

        # Raw SQLite file itself must not contain the submitted plaintext.
        assert secret_canary.encode("utf-8") not in db_path.read_bytes()

        assert client.delete("/api/history").status_code == 204
        assert client.get("/api/history").json()["items"] == []


def test_request_id_propagates_on_success_validation_and_rate_limit():
    app = create_app(Settings(enable_ml=False, rate_limit_requests=2, rate_limit_window_seconds=60))
    client = TestClient(app)

    ok = client.post("/api/analyze", json={"content": "https://example.org", "content_type": "url"})
    assert ok.status_code == 200
    assert ok.headers.get("x-request-id")

    bad = client.post("/api/analyze", json={"content": "   ", "content_type": "url"})
    assert bad.status_code == 422
    assert bad.headers.get("x-request-id")

    # Rate limiter runs before Pydantic validation, so request #2 (422) consumes a token.
    limited = client.post("/api/analyze", json={"content": "https://example.org", "content_type": "url"})
    assert limited.status_code == 429
    assert limited.headers.get("x-request-id")
    assert limited.headers.get("retry-after")


def test_frontend_contract_safety_warnings_and_dom_hygiene():
    html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    js = (FRONTEND_DIR / "app.js").read_text(encoding="utf-8")

    # Zero unsafe DOM sinks in JS
    for forbidden in ("innerHTML", "outerHTML", "document.write"):
        assert forbidden not in js

    # Required existing DOM IDs preserved for API/CI compatibility
    required_ids = (
        "analysis-form",
        "submit-button",
        "result",
        "error",
        "content",
        "content-type",
        "risk",
        "score",
        "score-breakdown",
        "analysis-meta",
        "analysis-mode",
        "ml-overall-status",
        "model-version",
        "ml-statuses",
        "embedded-url-warning",
        "factors-section",
        "factors",
        "findings",
        "disclaimer",
    )
    for dom_id in required_ids:
        assert f'id="{dom_id}"' in html

    # Accessibility & honest educational warnings present
    lowered = " ".join(html.lower().split())
    assert "skip to main content" in lowered
    assert "educational prototype" in lowered
    assert "low-risk result does not guarantee safety" in lowered
    assert "high-risk result does not prove fraud" in lowered
    assert "never enter passwords, otps" in lowered
    assert "never automatically blocks" in lowered
    assert "70.6%" in html and "87.5%" in html
    assert "AbortController" in js
    assert "x-request-id" in js


def test_runtime_model_spec_remains_msg_v1():
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})
