"""Module 17 automated usability-scenario, explanation-consistency, and privacy tests."""

import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "module17" / "scenarios.json"

REQUIRED_CATEGORIES = {
    "ordinary_legitimate_url",
    "suspicious_lookalike_domain",
    "misleading_userinfo_url",
    "shortened_url",
    "suspicious_urgency_sms",
    "otp_solicitation_sms",
    "ordinary_transactional_notification",
    "multilingual_or_non_ascii_text",
    "benign_potential_false_positive",
    "suspicious_potential_false_negative",
}

REQUIRED_SCENARIO_KEYS = {
    "id",
    "category",
    "content_type",
    "content",
    "expected_user_interpretation",
    "known_limitations",
    "ground_truth_rationale",
}


def _load_suite() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_scenario_fixture_schema_and_coverage():
    suite = _load_suite()
    assert suite.get("suite_version") == "module17-v1.0.0"
    scenarios = suite.get("scenarios", [])
    assert len(scenarios) >= len(REQUIRED_CATEGORIES)

    ids = set()
    categories = set()
    for item in scenarios:
        assert REQUIRED_SCENARIO_KEYS.issubset(item.keys())
        assert item["id"] not in ids, f"Duplicate scenario ID: {item['id']}"
        assert item["content_type"] in {"url", "message"}
        assert isinstance(item["content"], str) and item["content"].strip()
        assert isinstance(item["expected_user_interpretation"], str) and item["expected_user_interpretation"].strip()
        assert isinstance(item["known_limitations"], str) and item["known_limitations"].strip()
        assert isinstance(item["ground_truth_rationale"], str) and item["ground_truth_rationale"].strip()
        ids.add(item["id"])
        categories.add(item["category"])

    assert REQUIRED_CATEGORIES.issubset(categories)


def test_all_module17_scenarios_satisfy_contract_headers_and_log_privacy(caplog):
    suite = _load_suite()
    app = create_app(Settings(enable_ml=False, rate_limit_requests=100, rate_limit_window_seconds=60))
    client = TestClient(app)

    with caplog.at_level(logging.INFO):
        for scenario in suite["scenarios"]:
            resp = client.post(
                "/api/analyze",
                json={"content": scenario["content"], "content_type": scenario["content_type"]},
            )
            assert resp.status_code == 200, f"{scenario['id']} returned {resp.status_code}: {resp.text}"
            assert resp.headers.get("x-request-id"), f"{scenario['id']} missing X-Request-ID"
            csp = resp.headers.get("content-security-policy", "")
            assert "script-src 'self'" in csp

            data = resp.json()
            assert data["risk_level"] in {"low", "medium", "high"}
            assert isinstance(data["score"], int) and 0 <= data["score"] <= 100
            assert data["analysis_mode"] == "heuristic_only"
            assert data["score"] == data["heuristic_score"]

            ml_signal = data["ml_signal"]
            assert ml_signal["status"] == "disabled"
            assert data["heuristic_score"] + ml_signal["applied_delta"] == data["score"]
            assert ml_signal["applied_delta"] == ml_signal["ml_applied_delta"] + ml_signal["floor_adjustment"]

            # Explanations must be coherent with score
            if data["score"] > 0:
                assert len(data["factors"]) > 0, f"{scenario['id']} has score>0 with empty factors"
                assert len(data["findings"]) > 0, f"{scenario['id']} has score>0 with empty findings"

            # Disclaimers must never overclaim safety or proven fraud
            disclaimer = data["disclaimer"].lower()
            assert "not" in disclaimer
            assert "guaranteed safe" not in disclaimer
            assert "proven fraud" not in disclaimer

            # Raw submitted scenario text must never be written to logs
            assert scenario["content"] not in caplog.text


def test_module17_key_risk_interpretations_match_runtime_behavior():
    scenarios = {s["id"]: s for s in _load_suite()["scenarios"]}
    app = create_app(Settings(enable_ml=False, rate_limit_requests=100))
    client = TestClient(app)

    def analyze(sid: str) -> dict:
        s = scenarios[sid]
        r = client.post("/api/analyze", json={"content": s["content"], "content_type": s["content_type"]})
        assert r.status_code == 200
        return r.json()

    legit = analyze("M17-01")
    assert legit["risk_level"] == "low"

    lookalike = analyze("M17-02")
    assert lookalike["risk_level"] == "high"
    assert any(f["code"] == "brand_impersonation" for f in lookalike["factors"])

    userinfo = analyze("M17-03")
    assert userinfo["risk_level"] == "high"
    assert any("userinfo" in f["code"] for f in userinfo["factors"])

    otp = analyze("M17-06")
    assert otp["risk_level"] == "high"
    codes = {f["code"] for f in otp["factors"]}
    assert "otp_mention" in codes and "urgency_pressure" in codes

    benign_txn = analyze("M17-07")
    assert benign_txn["risk_level"] == "low"

    multilingual = analyze("M17-08")
    assert multilingual["risk_level"] == "low"

    # Subtle impersonation lure can be missed by keyword heuristics (documents FN risk)
    subtle_fn = analyze("M17-10")
    assert subtle_fn["risk_level"] == "low"


def test_invalid_and_oversized_inputs_fail_safely_without_leaking_content(caplog):
    app = create_app(Settings(enable_ml=False, max_request_body_bytes=2_048, rate_limit_requests=20))
    client = TestClient(app)

    secret_canary = "CANARY_NO_LEAK_773311"
    with caplog.at_level(logging.INFO):
        blank = client.post("/api/analyze", json={"content": "   ", "content_type": "url"})
        assert blank.status_code == 422

        bad_type = client.post("/api/analyze", json={"content": secret_canary, "content_type": "binary"})
        assert bad_type.status_code == 422
        assert "Traceback" not in bad_type.text

        oversized = client.post(
            "/api/analyze",
            json={"content": secret_canary + ("A" * 3_000), "content_type": "message"},
        )
        assert oversized.status_code == 413
        assert "Traceback" not in oversized.text

        assert secret_canary not in caplog.text
