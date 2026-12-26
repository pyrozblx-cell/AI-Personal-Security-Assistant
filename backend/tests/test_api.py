import pytest
from fastapi.testclient import TestClient

from app.main import app, resolve_frontend_dir

client = TestClient(app)


def test_home_serves_frontend_html():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "AI Personal Security Assistant" in response.text
    assert 'id="error"' in response.text


@pytest.mark.parametrize("asset_path", ["/static/app.js", "/static/styles.css"])
def test_static_assets_load(asset_path):
    response = client.get(asset_path)
    assert response.status_code == 200
    assert len(response.content) > 0


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": app.version,
        "ml_status": {
            "enabled": False,
            "url_model": "disabled",
            "message_model": "disabled",
        },
        "threat_intel_status": {
            "enabled": False,
            "provider": "disabled",
        },
    }


def test_analyze_valid_url():
    response = client.post(
        "/api/analyze",
        json={"content": "https://example.org", "content_type": "url"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_level"] == "low"
    assert data["score"] == 0
    assert isinstance(data["findings"], list) and len(data["findings"]) >= 1
    assert isinstance(data["disclaimer"], str) and data["disclaimer"]


def test_analyze_valid_message():
    response = client.post(
        "/api/analyze",
        json={"content": "Urgent! Share your OTP immediately", "content_type": "message"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_level"] == "high"
    assert data["score"] >= 50
    assert len(data["findings"]) >= 2


@pytest.mark.parametrize(
    "malformed_url",
    [
        "http://[::1",
        "https://[invalid]/path",
        "http://example.com:99999",
        "https://example.com:notaport",
        "http://",
        "://example.com",
        "https://exa mple.com",
    ],
)
def test_analyze_malformed_url_returns_200_not_500(malformed_url):
    response = client.post(
        "/api/analyze",
        json={"content": malformed_url, "content_type": "url"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_level"] in {"medium", "high"}
    assert isinstance(data["findings"], list) and len(data["findings"]) >= 1


def test_analyze_max_length_content_accepted():
    response = client.post(
        "/api/analyze",
        json={"content": "a" * 10000, "content_type": "message"},
    )
    assert response.status_code == 200


@pytest.mark.parametrize(
    "payload",
    [
        {"content": "", "content_type": "url"},
        {"content": "   ", "content_type": "message"},
        {"content": "a" * 10001, "content_type": "message"},
        {"content": "hello", "content_type": "email"},
        {"content": "hello"},
        {"content_type": "url"},
        {},
    ],
)
def test_analyze_invalid_input_returns_422(payload):
    response = client.post("/api/analyze", json=payload)
    assert response.status_code == 422
    assert isinstance(response.json()["detail"], list)


def test_analyze_invalid_json_returns_422():
    response = client.post(
        "/api/analyze",
        content="{not valid json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_resolve_frontend_dir_docker_layout(tmp_path, monkeypatch):
    monkeypatch.delenv("FRONTEND_DIR", raising=False)
    docker_app = tmp_path / "app"
    docker_main = docker_app / "app" / "main.py"
    docker_frontend = docker_app / "frontend"
    docker_main.parent.mkdir(parents=True)
    docker_main.touch()
    docker_frontend.mkdir(parents=True)

    assert resolve_frontend_dir(docker_main) == docker_frontend.resolve()


def test_resolve_frontend_dir_local_layout(tmp_path, monkeypatch):
    monkeypatch.delenv("FRONTEND_DIR", raising=False)
    local_main = tmp_path / "backend" / "app" / "main.py"
    local_frontend = tmp_path / "frontend"
    local_main.parent.mkdir(parents=True)
    local_main.touch()
    local_frontend.mkdir(parents=True)

    assert resolve_frontend_dir(local_main) == local_frontend.resolve()


def test_resolve_frontend_dir_env_override(tmp_path, monkeypatch):
    custom = tmp_path / "custom-ui"
    custom.mkdir()
    monkeypatch.setenv("FRONTEND_DIR", str(custom))

    assert resolve_frontend_dir() == custom.resolve()


def test_resolve_frontend_dir_invalid_env_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("FRONTEND_DIR", str(tmp_path / "does-not-exist"))

    with pytest.raises(RuntimeError, match="FRONTEND_DIR"):
        resolve_frontend_dir()


def test_resolve_frontend_dir_missing_raises(tmp_path, monkeypatch):
    monkeypatch.delenv("FRONTEND_DIR", raising=False)
    orphan_main = tmp_path / "a" / "b" / "main.py"
    orphan_main.parent.mkdir(parents=True)
    orphan_main.touch()

    with pytest.raises(RuntimeError, match="Frontend directory not found"):
        resolve_frontend_dir(orphan_main)
