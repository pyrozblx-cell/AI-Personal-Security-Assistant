"""Module 12 regression tests for modern SMS normalization, transactional safety, and scam detection."""

import pytest

from app.ml.module12_sms_experiments import (
    normalize_imc25_text,
    preprocess_message_no_mask_tokens,
)
from app.schemas import AnalysisRequest
from app.services.analyzer import analyze_input


def test_imc25_tag_normalization_and_no_mask_ablation():
    raw = "Delivery notice <DATE_TIME> from <NAMED_ENTITY>: reschedule at <URL> or call <PHONE_NUMBER>."
    norm = normalize_imc25_text(raw)
    assert "<URL>" not in norm and "<NAMED_ENTITY>" not in norm and "<DATE_TIME>" not in norm
    assert "https://example.invalid" in norm
    stripped = preprocess_message_no_mask_tokens("Call 999999 for $500 at https://example.org")
    assert "__num__" not in stripped and "__money__" not in stripped and "__url__" not in stripped
    assert "call" in stripped


@pytest.mark.parametrize(
    "benign_sms",
    [
        "Your bank transaction of $42.15 at City Grocer was completed. Balance: $512.80.",
        "Your order #48291 has shipped via ground courier. Delivery expected Thursday.",
        "Thank you for your payment of $120.00 for invoice #8812. No action needed.",
        "Your flight AB1234 departs from Gate C04 at 14:20.",
    ],
)
def test_legitimate_transactional_sms_remain_low_risk_heuristically(benign_sms):
    res = analyze_input(AnalysisRequest(content=benign_sms, content_type="message"))
    assert res.risk_level == "low", f"Unexpected heuristic FP on {benign_sms!r}: {res.findings}"


def test_legitimate_otp_notice_does_not_auto_whitelist_scam_otp_request():
    scam = "URGENT! Share your OTP immediately with support to unlock your suspended bank account."
    res = analyze_input(AnalysisRequest(content=scam, content_type="message"))
    assert res.risk_level == "high"
    assert any(f.code == "otp_mention" for f in res.factors)


@pytest.mark.parametrize(
    "smishing",
    [
        "Fake bank alert: Your account is suspended. Verify at https://evilpaypal.com/login immediately!",
        "Urgent delivery fee due! Update credentials at https://bit.ly/3fakeFee within 2 hours.",
        "Security alert: Share your password and verification code right now to stop wire transfer.",
    ],
)
def test_modern_smishing_and_credential_theft_flagged_high_risk(smishing):
    res = analyze_input(AnalysisRequest(content=smishing, content_type="message"))
    assert res.risk_level == "high", f"Missed smishing: {smishing!r}"


def test_malformed_adversarial_and_long_messages_handled_safely():
    long_msg = "hello " * 1600  # ~9600 chars, under 10,000 limit
    res = analyze_input(AnalysisRequest(content=long_msg, content_type="message"))
    assert res.risk_level == "low"

    adv = "Check <script>alert(1)</script> and javascript:alert(1) now"
    res_adv = analyze_input(AnalysisRequest(content=adv, content_type="message"))
    assert res_adv.risk_level == "high"
    assert res_adv.score >= 80
