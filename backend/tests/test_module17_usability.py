"""Module 17 automated usability-scenario, explanation-consistency, and privacy tests."""

import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.services.message_analyzer import MAX_EMBEDDED_URLS, analyze_message, extract_urls

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "module17" / "scenarios.json"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"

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


def test_builtin_urgency_otp_message_is_analyzed_correctly():
    app = create_app(Settings(enable_ml=False, rate_limit_requests=20))
    client = TestClient(app)
    sample = "URGENT! Share your verification code immediately or your account will be suspended."

    as_msg = client.post("/api/analyze", json={"content": sample, "content_type": "message"})
    assert as_msg.status_code == 200
    msg_data = as_msg.json()
    assert msg_data["risk_level"] == "high"
    assert msg_data["score"] == 55
    assert {f["code"] for f in msg_data["factors"]} == {"otp_mention", "urgency_pressure"}
    # Contains no URL, so ML embedded URL count is accurately 0 evaluated / 0 skipped.
    assert msg_data["ml_signal"]["embedded_url_model"]["evaluated_url_count"] == 0
    assert msg_data["ml_signal"]["embedded_url_model"]["skipped_url_count"] == 0

    # If mistakenly submitted as a URL, it still never returns LOW 0/100.
    as_url = client.post("/api/analyze", json={"content": sample, "content_type": "url"})
    assert as_url.status_code == 200
    url_data = as_url.json()
    assert url_data["risk_level"] == "medium"
    assert url_data["score"] == 30


def test_embedded_url_extraction_and_heuristic_findings():
    assert extract_urls("No links here, just checking in.") == []

    one = "Please review https://paypal-security-update.example/signin"
    assert extract_urls(one) == ["https://paypal-security-update.example/signin"]
    assert any(f.code == "embedded_url:brand_impersonation" for f in analyze_message(one))

    many = " ".join(f"https://host{i}.example/p" for i in range(MAX_EMBEDDED_URLS + 2))
    extracted_many = extract_urls(many)
    assert len(extracted_many) == MAX_EMBEDDED_URLS + 2
    many_codes = {f.code for f in analyze_message(many)}
    assert "embedded_url_truncated" in many_codes

    malformed = "Do not open javascript:alert(1)"
    assert extract_urls(malformed) == ["javascript:alert"]
    assert any(f.code == "embedded_url:dangerous_scheme" for f in analyze_message(malformed))

    shortened = "Track here: https://www.bit.ly/3xTestLink"
    assert extract_urls(shortened) == ["https://www.bit.ly/3xTestLink"]
    assert any(f.code == "embedded_url:url_shortener" for f in analyze_message(shortened))

    lookalike = "Sign in at https://accounts.google.com@login-verify.example/auth"
    assert extract_urls(lookalike) == ["https://accounts.google.com@login-verify.example/auth"]
    lookalike_codes = {f.code for f in analyze_message(lookalike)}
    assert "embedded_url:deceptive_userinfo" in lookalike_codes


def test_legitimate_transactional_and_embedded_link_examples_behave_as_expected():
    html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    assert "Legitimate delivery SMS" in html
    assert "SMS with lookalike link" in html

    app = create_app(Settings(enable_ml=False, rate_limit_requests=20))
    client = TestClient(app)

    txn = client.post(
        "/api/analyze",
        json={
            "content": "Your parcel #1042 has been dispatched and is scheduled for delivery tomorrow between 9 AM and 5 PM.",
            "content_type": "message",
        },
    )
    assert txn.status_code == 200
    assert txn.json()["risk_level"] == "low"
    assert txn.json()["score"] == 0

    sms_link = client.post(
        "/api/analyze",
        json={
            "content": "Account alert: please review activity at https://paypal-security-update.example/signin",
            "content_type": "message",
        },
    )
    assert sms_link.status_code == 200
    sms_data = sms_link.json()
    assert sms_data["risk_level"] == "high"
    assert any(f["code"] == "embedded_url:brand_impersonation" for f in sms_data["factors"])


def test_frontend_risk_communication_and_plain_language_rendering():
    html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    js = (FRONTEND_DIR / "app.js").read_text(encoding="utf-8")
    css = (FRONTEND_DIR / "styles.css").read_text(encoding="utf-8")

    # Dedicated recommended-action box & safe DOM hygiene preserved
    assert 'id="recommended-action"' in html
    for forbidden in ("innerHTML", "outerHTML", "document.write"):
        assert forbidden not in js

    # LOW does not mean verified safe
    assert "NOT a safety certification" in js
    assert "Do not follow unexpected links or requests merely because the score is low." in js
    # MEDIUM gives clear next action
    assert "Caution advised" in js
    assert "Review the specific warning signs listed below before taking any action." in js
    # HIGH gives explicit protective recommendation
    assert "do not open the link or respond to this message" in js
    assert "Never share OTPs, verification codes, passwords, PINs, or payment information." in js
    # Plain-language labels + copy-friendly tag separator + disabled ML clarification
    assert "Rule check" in js
    assert "Minimum high-risk score" in js
    assert "tag-sep" in js and "tag-sep" in css
    assert "rule-based link checks still run automatically" in js
    # CI compatibility preserved for mode codes
    assert "hybrid_heuristic_ml" in js
    assert "hybrid_partial_ml" in js
    # LOW badge uses neutral slate palette instead of green certification color
    assert ".risk-badge.risk-low { background: #1e2b3b;" in css
