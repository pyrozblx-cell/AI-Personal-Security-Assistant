"""Module 18 independent adversarial, robustness, and offline latency reliability tests."""

import logging
import time

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.unicode_norm import normalize_unicode
from app.services.message_analyzer import MAX_EMBEDDED_URLS, analyze_message, extract_urls


def _make_client() -> TestClient:
    return TestClient(create_app(Settings(enable_ml=False, rate_limit_requests=100, rate_limit_window_seconds=60)))


def test_adversarial_url_lookalike_homoglyph_and_shortener_checks():
    client = _make_client()

    lookalike = client.post(
        "/api/analyze",
        json={"content": "https://paypal-security-update.example/signin", "content_type": "url"},
    )
    assert lookalike.status_code == 200
    assert lookalike.json()["risk_level"] == "high"
    assert any(f["code"] == "brand_impersonation" for f in lookalike.json()["factors"])

    # Cyrillic 'а' (U+0430) inside Latin hostname triggers mixed-script homograph floor
    homoglyph = client.post(
        "/api/analyze",
        json={"content": "https://p\u0430ypal.example/login", "content_type": "url"},
    )
    assert homoglyph.status_code == 200
    assert homoglyph.json()["risk_level"] == "high"
    assert any("homograph" in f["code"] for f in homoglyph.json()["factors"])

    shortened = client.post(
        "/api/analyze",
        json={"content": "https://www.bit.ly/3xModule18Test", "content_type": "url"},
    )
    assert shortened.status_code == 200
    assert any(f["code"] == "url_shortener" for f in shortened.json()["factors"])


def test_unicode_obfuscation_and_zero_width_handling_preserves_original():
    obfuscated = "UR\u200bGENT: Verify your p\u0430ypal account now!"
    res = normalize_unicode(obfuscated, mode="E_full")
    assert res.original_text == obfuscated
    assert "\u200b" not in res.normalized_text
    assert res.is_mixed_script is True
    assert res.removed_zero_width_count >= 1

    # Idempotency check
    res2 = normalize_unicode(res.normalized_text, mode="E_full")
    assert res2.normalized_text == res.normalized_text


def test_adversarial_sms_lures_vs_legitimate_notifications():
    client = _make_client()

    # OTP + urgency + impersonation lure
    lure = client.post(
        "/api/analyze",
        json={
            "content": "URGENT! Share your verification code immediately or your account will be suspended.",
            "content_type": "message",
        },
    )
    assert lure.status_code == 200
    assert lure.json()["risk_level"] == "high"

    # Legitimate delivery notification stays LOW
    delivery = client.post(
        "/api/analyze",
        json={
            "content": "Your parcel #4419 has been dispatched and is scheduled for delivery tomorrow between 9 AM and 5 PM.",
            "content_type": "message",
        },
    )
    assert delivery.status_code == 200
    assert delivery.json()["risk_level"] == "low"

    # Legitimate banking statement reminder (no OTP/urgency/link) stays LOW
    banking = client.post(
        "/api/analyze",
        json={
            "content": "Your monthly account statement is now available inside your official banking app.",
            "content_type": "message",
        },
    )
    assert banking.status_code == 200
    assert banking.json()["risk_level"] == "low"

    # Legitimate account-security OTP notification still raises OTP caution (documented FP trade-off)
    security_otp = client.post(
        "/api/analyze",
        json={
            "content": "Your one-time verification code is 123456. Never share this code with anyone.",
            "content_type": "message",
        },
    )
    assert security_otp.status_code == 200
    assert any(f["code"] == "otp_mention" for f in security_otp.json()["factors"])


def test_embedded_and_multiple_links_plus_non_english_and_long_inputs(caplog):
    client = _make_client()
    canary = "M18_PRIVACY_CANARY_8821"

    multi_msg = " ".join(f"https://link{i}.example/p" for i in range(MAX_EMBEDDED_URLS + 3))
    assert len(extract_urls(multi_msg)) == MAX_EMBEDDED_URLS + 3
    assert any(f.code == "embedded_url_truncated" for f in analyze_message(multi_msg))

    # Non-English Vietnamese message renders safely without crash
    non_en = client.post(
        "/api/analyze",
        json={
            "content": "Xin chào! Lịch hẹn của bạn vào ngày mai lúc 9 giờ sáng tại Phòng khám.",
            "content_type": "message",
        },
    )
    assert non_en.status_code == 200
    assert non_en.json()["risk_level"] == "low"

    # Unusually long but valid message (<=10,000 chars) handled safely & fast offline
    long_msg = f"Notice {canary} " + ("word " * 1_500)
    with caplog.at_level(logging.INFO):
        t0 = time.perf_counter()
        resp = client.post("/api/analyze", json={"content": long_msg, "content_type": "message"})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert resp.status_code == 200
    assert elapsed_ms < 2_000.0
    assert canary not in caplog.text

    # Malformed URL fails safely with non-500 response
    malformed = client.post("/api/analyze", json={"content": "http://[invalid-ipv6", "content_type": "url"})
    assert malformed.status_code == 200
    assert malformed.json()["risk_level"] in {"low", "medium", "high"}
