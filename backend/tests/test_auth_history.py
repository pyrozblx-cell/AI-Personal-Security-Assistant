"""Tests for Module 8 optional auth, scrypt hashing, sessions, rate limiting, and user-isolated history."""

import io
import json
import logging
import sqlite3
import time

from fastapi.testclient import TestClient

from app.core.auth import (
    SESSION_COOKIE_NAME,
    hash_password,
    hash_session_token,
    verify_password,
)
from app.core.config import Settings
from app.core.logging import JsonFormatter
from app.main import create_app


def _make_auth_app(tmp_path, **overrides):
    db_path = tmp_path / "auth_test.db"
    settings = Settings(
        app_env="test",
        enable_auth=True,
        auth_db_path=str(db_path),
        cookie_secure=overrides.pop("cookie_secure", False),  # TestClient uses http://testserver
        session_ttl_seconds=overrides.pop("session_ttl_seconds", 3600),
        auth_rate_limit_requests=overrides.pop("auth_rate_limit_requests", 20),
        history_retention_days=overrides.pop("history_retention_days", 30),
        history_max_per_user=overrides.pop("history_max_per_user", 50),
        **overrides,
    )
    return create_app(settings), db_path


def test_auth_disabled_by_default_and_guest_mode_works():
    app = create_app(Settings(app_env="test", enable_auth=False))
    with TestClient(app) as client:
        assert client.post("/api/auth/login", json={"username": "alice", "password": "StrongPassword123!"}).status_code == 404
        assert client.get("/api/history").status_code == 404
        assert client.post("/api/analyze", json={"content": "https://example.org", "content_type": "url"}).status_code == 200


def test_password_hashing_uses_salted_scrypt_and_constant_time_verify():
    h1 = hash_password("CorrectHorseBatteryStaple!")
    h2 = hash_password("CorrectHorseBatteryStaple!")
    assert h1.startswith("scrypt$")
    assert h1 != h2  # unique random salt per hash
    assert "CorrectHorse" not in h1
    assert verify_password("CorrectHorseBatteryStaple!", h1) is True
    assert verify_password("WrongPassword123456!", h1) is False
    assert verify_password("x", "invalid-format") is False


def test_register_login_me_logout_and_hashed_storage(tmp_path):
    app, db_path = _make_auth_app(tmp_path, cookie_secure=True)
    secret_pw = "MyUniquePassphrase!987"
    with TestClient(app, base_url="https://testserver") as client:
        # Weak password rejected
        assert client.post("/api/auth/register", json={"username": "alice", "password": "short"}).status_code == 422

        reg = client.post("/api/auth/register", json={"username": "Alice_01", "password": secret_pw})
        assert reg.status_code == 201
        assert reg.json()["username"] == "alice_01"
        set_cookie = reg.headers["set-cookie"].lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie
        assert "secure" in set_cookie

        raw_token = client.cookies.get(SESSION_COOKIE_NAME)
        assert raw_token and len(raw_token) >= 20

        # Duplicate registration rejected
        assert client.post("/api/auth/register", json={"username": "alice_01", "password": secret_pw}).status_code == 409

        # DB stores ONLY scrypt hash and SHA-256 token hash (never plaintext password or raw token!)
        conn = sqlite3.connect(db_path)
        pw_in_db = conn.execute("SELECT password_hash FROM users WHERE username = 'alice_01'").fetchone()[0]
        tok_in_db = conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
        conn.close()
        assert secret_pw not in pw_in_db and pw_in_db.startswith("scrypt$")
        assert raw_token != tok_in_db and tok_in_db == hash_session_token(raw_token)

        # Authenticated /api/auth/me works
        assert client.get("/api/auth/me").status_code == 200

        # Wrong password & unknown user return identical 401 message
        r_wrong = client.post("/api/auth/login", json={"username": "alice_01", "password": "WrongPassword123!"})
        r_ghost = client.post("/api/auth/login", json={"username": "nobody_99", "password": "WrongPassword123!"})
        assert r_wrong.status_code == r_ghost.status_code == 401
        assert r_wrong.json()["detail"] == r_ghost.json()["detail"] == "Invalid credentials."

        # Logout revokes the token even if replayed via Bearer header
        assert client.post("/api/auth/logout").status_code == 204
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw_token}"}).status_code == 401


def test_session_expiry_and_login_rate_limiting(tmp_path):
    app, db_path = _make_auth_app(tmp_path, auth_rate_limit_requests=3)
    with TestClient(app) as client:
        reg = client.post("/api/auth/register", json={"username": "bob_user", "password": "StrongPassword!111"})
        assert reg.status_code == 201
        tok = client.cookies.get(SESSION_COOKIE_NAME)

        # Force-expire session row in SQLite
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE sessions SET expires_at = ?;", (time.time() - 10,))
        conn.commit()
        conn.close()

        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401

        # Rate limiter: 1 register + 2 logins = 3 allowed; 4th auth request -> 429
        assert client.post("/api/auth/login", json={"username": "bob_user", "password": "WrongPassword!111"}).status_code == 401
        assert client.post("/api/auth/login", json={"username": "bob_user", "password": "WrongPassword!111"}).status_code == 401
        limited = client.post("/api/auth/login", json={"username": "bob_user", "password": "WrongPassword!111"})
        assert limited.status_code == 429


def test_history_privacy_isolation_deletion_and_retention(tmp_path):
    app, db_path = _make_auth_app(tmp_path, history_max_per_user=2)
    secret_url = "https://private-canary-history.example/secret?otp=123456"

    with TestClient(app) as client_a, TestClient(app) as client_b, TestClient(app) as guest:
        assert client_a.post("/api/auth/register", json={"username": "user_a", "password": "PasswordAlpha!123"}).status_code == 201
        assert client_b.post("/api/auth/register", json={"username": "user_b", "password": "PasswordBeta!1234"}).status_code == 201

        # Guest analysis saves NO history
        assert guest.post("/api/analyze", json={"content": "https://guest.example", "content_type": "url"}).status_code == 200

        # User A analyzes 3 items (max_per_user=2 prunes oldest automatically)
        assert client_a.post("/api/analyze", json={"content": "https://first.example", "content_type": "url"}).status_code == 200
        assert client_a.post("/api/analyze", json={"content": "https://second.example", "content_type": "url"}).status_code == 200
        assert client_a.post("/api/analyze", json={"content": secret_url, "content_type": "url"}).status_code == 200

        hist_a = client_a.get("/api/history").json()["items"]
        assert len(hist_a) == 2
        # Raw URL never appears in API history response or SQLite DB
        assert "private-canary-history" not in json.dumps(hist_a)
        conn = sqlite3.connect(db_path)
        db_dump = str(conn.execute("SELECT * FROM analysis_history").fetchall())
        conn.close()
        assert "private-canary-history" not in db_dump
        assert "123456" not in db_dump

        item_id = hist_a[0]["item_id"]

        # User B sees empty history and CANNOT delete User A's item (404)
        assert client_b.get("/api/history").json()["items"] == []
        assert client_b.delete(f"/api/history/{item_id}").status_code == 404

        # User A deletes single item and clears remaining
        assert client_a.delete(f"/api/history/{item_id}").status_code == 204
        assert len(client_a.get("/api/history").json()["items"]) == 1
        assert client_a.delete("/api/history").status_code == 204
        assert client_a.get("/api/history").json()["items"] == []

        # Retention expiry purge removes expired rows automatically
        client_a.post("/api/analyze", json={"content": "https://old.example", "content_type": "url"})
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE analysis_history SET expires_at = ?;", (time.time() - 5,))
        conn.commit()
        conn.close()
        assert client_a.get("/api/history").json()["items"] == []


def test_auth_logs_never_expose_passwords_or_tokens(tmp_path):
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    app, _ = _make_auth_app(tmp_path)
    sec_logger = logging.getLogger("security_assistant")
    sec_logger.addHandler(handler)
    pw = "SuperSecretLogCanary!555"
    try:
        with TestClient(app) as client:
            client.post("/api/auth/register", json={"username": "loguser", "password": pw})
            tok = client.cookies.get(SESSION_COOKIE_NAME)
            client.get("/api/auth/me")
            client.post("/api/auth/logout")
    finally:
        sec_logger.removeHandler(handler)

    logged = stream.getvalue()
    assert pw not in logged
    assert tok not in logged
    assert "loguser" not in logged
