"""Module 9 deployment, configuration hygiene, and container-hardening tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_env_example_documents_all_settings_fields():
    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    documented_keys = set()
    for line in env_example.splitlines():
        stripped = line.strip().lstrip("#").strip()
        if "=" in stripped and not stripped.startswith("http"):
            key = stripped.split("=", 1)[0].strip()
            if key.isupper() and key.replace("_", "").isalnum():
                documented_keys.add(key)

    expected_keys = {name.upper() for name in Settings.model_fields if name not in {"app_name", "app_version"}}
    missing = expected_keys - documented_keys
    assert not missing, f"Settings fields missing from .env.example: {sorted(missing)}"


def test_dockerfile_hardening_invariants():
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER appuser" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "STOPSIGNAL SIGTERM" in dockerfile
    assert "--no-access-log" in dockerfile
    assert "requirements-dev.txt" not in dockerfile
    assert "requirements-ml.txt" not in dockerfile


def test_docker_compose_hardening_invariants():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose and "- ALL" in compose
    assert "noexec,nosuid" in compose
    assert "127.0.0.1:8000:8000" in compose


def test_auth_store_closes_cleanly_on_app_shutdown(tmp_path):
    db_path = tmp_path / "shutdown_test.db"
    app = create_app(Settings(app_env="test", enable_auth=True, auth_db_path=str(db_path)))
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert app.state.auth_store is not None
    # After lifespan teardown, SQLite connection is closed safely (execute raises ProgrammingError).
    import sqlite3

    try:
        app.state.auth_store._conn.execute("SELECT 1;")
    except sqlite3.ProgrammingError:
        pass
    else:
        raise AssertionError("Expected SQLite connection to be closed on FastAPI shutdown.")
