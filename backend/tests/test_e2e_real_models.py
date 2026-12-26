"""Automated regression tests for Module 5 Milestone 4 real-model E2E validation."""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.verify_e2e_api import (
    EXPECTED_MSG_VERSION,
    EXPECTED_URL_VERSION,
    assert_logs_are_privacy_safe,
    assert_no_sensitive_details,
    assert_scoring_invariants,
    load_independent_pins_from_env,
)
from app.services.hybrid_scorer import CRITICAL_FLOORS


def test_independent_pins_required_from_env():
    with pytest.raises(ValueError, match="URL_MODEL_SHA256"):
        load_independent_pins_from_env({})
    with pytest.raises(ValueError, match="URL_MODEL_SHA256"):
        load_independent_pins_from_env({"URL_MODEL_SHA256": "not-a-hash", "MESSAGE_MODEL_SHA256": "b" * 64})
    with pytest.raises(ValueError, match="MESSAGE_MODEL_SHA256"):
        load_independent_pins_from_env({"URL_MODEL_SHA256": "a" * 64})
    url_pin, msg_pin = load_independent_pins_from_env(
        {"URL_MODEL_SHA256": "a" * 64, "MESSAGE_MODEL_SHA256": "b" * 64}
    )
    assert url_pin == "a" * 64
    assert msg_pin == "b" * 64


def test_assert_logs_are_privacy_safe_catches_leaks():
    assert_logs_are_privacy_safe('{"message": "Analysis completed"}', canaries=("secret123",), forbidden_pins=("a" * 64,))
    with pytest.raises(AssertionError, match="Submitted content leaked"):
        assert_logs_are_privacy_safe("url=secret123", canaries=("secret123",))
    with pytest.raises(AssertionError, match="Model SHA-256 pin leaked"):
        assert_logs_are_privacy_safe("pin=" + ("a" * 64), canaries=(), forbidden_pins=("a" * 64,))
    with pytest.raises(AssertionError, match="Sensitive artifact detail leaked"):
        assert_logs_are_privacy_safe("loading model.skops", canaries=())


def test_assert_no_sensitive_details_catches_leaks():
    assert_no_sensitive_details({"risk_level": "low"}, forbidden_pins=("c" * 64,), models_dir="/opt/models")
    with pytest.raises(AssertionError, match="Sensitive detail leaked"):
        assert_no_sensitive_details({"note": "/opt/models/url/model.skops"}, forbidden_pins=(), models_dir="/opt/models")
    with pytest.raises(AssertionError, match="Model SHA-256 pin leaked"):
        assert_no_sensitive_details({"note": "c" * 64}, forbidden_pins=("c" * 64,), models_dir="")


def test_real_model_e2e_regression_with_independent_pins():
    """Run real-model FastAPI E2E checks when independent env pins & artifacts are supplied.

    In CI, ``ML_E2E_REQUIRE_REAL=1`` guarantees this test runs and fails (never skips)
    if real artifacts or independent pins are missing.
    """
    require_real = os.getenv("ML_E2E_REQUIRE_REAL") == "1"
    url_pin = os.getenv("URL_MODEL_SHA256", "").strip()
    msg_pin = os.getenv("MESSAGE_MODEL_SHA256", "").strip()
    models_dir = Path(os.getenv("ML_MODELS_DIR") or (Path(__file__).resolve().parents[2] / "ml-models"))

    if not require_real and not (url_pin and msg_pin and (models_dir / "url-classification" / "model.skops").is_file()):
        pytest.skip("Real model artifacts and independent SHA-256 env pins are only provisioned in CI (Ubuntu).")

    url_pin, msg_pin = load_independent_pins_from_env()
    settings = Settings(
        app_env="test",
        enable_ml=True,
        ml_models_dir=str(models_dir),
        url_model_sha256=url_pin,
        message_model_sha256=msg_pin,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert health["ml_status"] == {
            "enabled": True,
            "url_model": "loaded",
            "message_model": "loaded",
        }

        url_res = client.post("/api/analyze", json={"content": "https://evilpaypal.com/login?verify=1", "content_type": "url"})
        assert url_res.status_code == 200
        url_data = url_res.json()
        assert url_data["analysis_mode"] == "hybrid_heuristic_ml"
        assert url_data["model_version"] == EXPECTED_URL_VERSION
        assert url_data["score"] >= CRITICAL_FLOORS["brand_impersonation"]
        assert_scoring_invariants(url_data)
        assert_no_sensitive_details(url_data, forbidden_pins=(url_pin, msg_pin), models_dir=str(models_dir))

        msg_res = client.post(
            "/api/analyze",
            json={"content": "URGENT! Claim your free cash prize now. Call 999999!", "content_type": "message"},
        )
        assert msg_res.status_code == 200
        msg_data = msg_res.json()
        assert msg_data["analysis_mode"] == "hybrid_heuristic_ml"
        assert msg_data["model_version"] == EXPECTED_MSG_VERSION
        assert_scoring_invariants(msg_data)
        assert_no_sensitive_details(msg_data, forbidden_pins=(url_pin, msg_pin), models_dir=str(models_dir))
