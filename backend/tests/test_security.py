import io
import json
import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

from app.core.config import Settings
from app.core.logging import JsonFormatter, redact_sensitive_text
from app.core.rate_limit import SlidingWindowRateLimiter, get_client_identifier
from app.main import create_app


def _make_request(client_host: str = "10.0.0.1", headers: dict[str, str] | None = None) -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/analyze",
        "headers": raw_headers,
        "client": (client_host, 12345),
    }
    return Request(scope)


# --- 1. Configuration tests ---


def test_settings_parses_csv_and_json_origins():
    csv_settings = Settings(allowed_origins="https://a.example.com, https://b.example.com")
    assert csv_settings.allowed_origins == ["https://a.example.com", "https://b.example.com"]

    json_settings = Settings(allowed_origins='["https://c.example.com"]')
    assert json_settings.allowed_origins == ["https://c.example.com"]

    empty_settings = Settings(allowed_origins="")
    assert empty_settings.allowed_origins == []


def test_settings_rejects_wildcard_cors_with_credentials():
    with pytest.raises(ValidationError, match="wildcard"):
        Settings(allowed_origins=["*"], allow_credentials=True)


def test_docs_enabled_in_dev_disabled_in_production():
    dev_client = TestClient(create_app(Settings(app_env="development")))
    assert dev_client.get("/docs").status_code == 200

    prod_client = TestClient(create_app(Settings(app_env="production")))
    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404


# --- 2. Security headers & HSTS tests ---


def test_security_headers_present_and_hsts_off_over_http():
    client = TestClient(create_app(Settings(app_env="production", enable_hsts=True)))
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert "X-Request-ID" in response.headers
    # Plain HTTP request must not receive HSTS.
    assert "Strict-Transport-Security" not in response.headers


def test_hsts_sent_when_enabled_over_https_direct():
    client = TestClient(
        create_app(Settings(app_env="production", enable_hsts=True, hsts_max_age=31536000)),
        base_url="https://testserver",
    )
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_hsts_sent_via_trusted_proxy_forwarded_proto():
    client = TestClient(
        create_app(Settings(app_env="production", enable_hsts=True, trusted_proxy_hops=1)),
    )
    response = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert response.status_code == 200
    assert "Strict-Transport-Security" in response.headers

    # Ignored when trusted_proxy_hops=0.
    untrusted_client = TestClient(
        create_app(Settings(app_env="production", enable_hsts=True, trusted_proxy_hops=0)),
    )
    response_untrusted = untrusted_client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert "Strict-Transport-Security" not in response_untrusted.headers


# --- 3. Rate limiting & proxy safety tests ---


def test_analyze_rate_limit_returns_429_and_health_exempt():
    client = TestClient(create_app(Settings(rate_limit_requests=2, rate_limit_window_seconds=60)))
    payload = {"content": "https://example.org", "content_type": "url"}

    r1 = client.post("/api/analyze", json=payload)
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"

    r2 = client.post("/api/analyze", json=payload)
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.post("/api/analyze", json=payload)
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1
    assert r3.headers["X-RateLimit-Remaining"] == "0"
    assert r3.headers["X-Content-Type-Options"] == "nosniff"
    assert "rate limit" in r3.json()["detail"].lower()

    # Health endpoint remains accessible.
    assert client.get("/api/health").status_code == 200


def test_proxy_safe_client_identifier():
    req = _make_request("10.0.0.1", {"X-Forwarded-For": "1.2.3.4, 203.0.113.10"})
    # Untrusted proxy: ignore X-Forwarded-For completely.
    assert get_client_identifier(req, trusted_proxy_hops=0) == "10.0.0.1"
    # 1 trusted proxy: rightmost hop is the real client; spoofed leftmost IP is ignored.
    assert get_client_identifier(req, trusted_proxy_hops=1) == "203.0.113.10"
    # 2 trusted proxies: second from right.
    assert get_client_identifier(req, trusted_proxy_hops=2) == "1.2.3.4"
    # More hops requested than present: safe fallback.
    assert get_client_identifier(req, trusted_proxy_hops=3) == "10.0.0.1"
    # Malformed IP in header: safe fallback.
    bad = _make_request("10.0.0.1", {"X-Forwarded-For": "not-an-ip"})
    assert get_client_identifier(bad, trusted_proxy_hops=1) == "10.0.0.1"


def test_rate_limiter_respects_max_clients_bound():
    limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60, max_clients=100)
    for i in range(150):
        allowed, _, _ = limiter.check(f"192.0.2.{i % 250}")
        assert allowed
    assert len(limiter._buckets) <= 100


# --- 4. Request size & malformed JSON protection ---


def test_oversized_request_content_length_rejected_413():
    client = TestClient(create_app(Settings(max_request_body_bytes=1024)))
    big_payload = {"content": "a" * 2000, "content_type": "message"}
    response = client.post("/api/analyze", json=big_payload)
    assert response.status_code == 413
    assert response.json() == {"detail": "Request payload is too large."}
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_oversized_request_streamed_without_content_length_rejected_413():
    client = TestClient(create_app(Settings(max_request_body_bytes=1024)))

    def body_stream():
        for _ in range(5):
            yield b'{"content": "' + (b"x" * 300) + b'"}'

    response = client.post(
        "/api/analyze",
        content=body_stream(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_invalid_content_length_header_rejected_400():
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": "abc"},
    )
    assert response.status_code == 400


def test_invalid_json_returns_safe_422_without_input_echo():
    client = TestClient(create_app())
    secret_marker = "SUPER_SECRET_OTP_991122"
    response = client.post(
        "/api/analyze",
        content=f'{{"content": "{secret_marker}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert secret_marker not in response.text
    assert isinstance(response.json()["detail"], list)


def test_validation_error_omits_raw_input_echo():
    client = TestClient(create_app())
    secret_marker = "MY_PRIVATE_PASSWORD_12345"
    response = client.post(
        "/api/analyze",
        json={"content": secret_marker, "content_type": "invalid_type"},
    )
    assert response.status_code == 422
    body = response.json()
    assert secret_marker not in json.dumps(body)
    assert isinstance(body["detail"], list)
    assert all({"type", "loc", "msg"}.issubset(item.keys()) for item in body["detail"])


# --- 5. CORS tests ---


def test_cors_denies_cross_origin_by_default():
    client = TestClient(create_app(Settings(allowed_origins=[])))
    response = client.options(
        "/api/analyze",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in response.headers


def test_cors_allows_only_configured_origins():
    client = TestClient(create_app(Settings(allowed_origins=["https://trusted.example"])))

    allowed = client.options(
        "/api/analyze",
        headers={
            "Origin": "https://trusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://trusted.example"

    denied = client.options(
        "/api/analyze",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in denied.headers


# --- 6. Safe unhandled exception handling ---


def test_unhandled_exception_does_not_leak_internals():
    test_app = create_app(Settings(app_env="production"))

    @test_app.get("/api/_boom")
    def boom():
        raise RuntimeError("Sensitive detail: /etc/shadow db_password=abc")

    client = TestClient(test_app, raise_server_exceptions=False)
    response = client.get("/api/_boom")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "An internal server error occurred."
    assert "request_id" in body
    assert "/etc/shadow" not in response.text
    assert "RuntimeError" not in response.text
    assert "db_password" not in response.text


# --- 7. Structured logging & sensitive-data redaction ---


def test_redact_sensitive_text_masks_secrets():
    sample = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
        "password=SuperSecret! otp=482910 api_key=sk-1234567890abcdef "
        "card 4111 2222 3333 4444"
    )
    redacted = redact_sensitive_text(sample)
    assert "SuperSecret!" not in redacted
    assert "482910" not in redacted
    assert "sk-1234567890abcdef" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "4111 2222 3333 4444" not in redacted
    assert "[REDACTED]" in redacted


def test_analyze_request_does_not_log_submitted_content():
    client = TestClient(create_app(Settings(app_env="development")))
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    app_logger = logging.getLogger("security_assistant")
    old_handlers = list(app_logger.handlers)
    app_logger.handlers = [handler]

    try:
        secret_text = "Urgent! My OTP is 987654 and password=hunter2 at https://secret-bank.example"
        response = client.post(
            "/api/analyze",
            json={"content": secret_text, "content_type": "message"},
        )
        assert response.status_code == 200
    finally:
        app_logger.handlers = old_handlers

    logs = stream.getvalue()
    assert logs.strip()
    assert "987654" not in logs
    assert "hunter2" not in logs
    assert "secret-bank.example" not in logs
    for line in logs.strip().splitlines():
        parsed = json.loads(line)
        assert "timestamp" in parsed and "level" in parsed and "message" in parsed
