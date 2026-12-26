import pytest
from pydantic import ValidationError

from app.schemas import AnalysisRequest
from app.services.analyzer import analyze_input


def test_message_with_otp_and_urgency_is_flagged():
    result = analyze_input(AnalysisRequest(
        content="Urgent! Share your OTP immediately",
        content_type="message",
    ))
    assert result.risk_level in {"medium", "high"}
    assert result.findings


def test_https_url_without_obvious_indicators():
    result = analyze_input(AnalysisRequest(
        content="https://example.org",
        content_type="url",
    ))
    assert result.risk_level == "low"


def test_http_url_is_flagged():
    result = analyze_input(AnalysisRequest(
        content="http://example.org",
        content_type="url",
    ))
    assert result.risk_level == "medium"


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
        "https://example.com\n/login",
    ],
)
def test_malformed_urls_do_not_raise(malformed_url):
    result = analyze_input(AnalysisRequest(content=malformed_url, content_type="url"))
    assert result.risk_level in {"medium", "high"}
    assert 0 <= result.score <= 100
    assert result.findings


def test_https_url_with_valid_port_is_low_risk():
    result = analyze_input(AnalysisRequest(
        content="https://example.org:443/account",
        content_type="url",
    ))
    assert result.risk_level == "low"
    assert result.score == 0


def test_url_with_ip_shortener_and_at_symbol_is_high_risk():
    result = analyze_input(AnalysisRequest(
        content="http://user@192.168.1.1/login",
        content_type="url",
    ))
    assert result.risk_level == "high"
    assert result.score >= 50


def test_url_shortener_is_flagged():
    result = analyze_input(AnalysisRequest(
        content="https://bit.ly/abc123",
        content_type="url",
    ))
    assert result.risk_level == "medium"
    assert any("shortening" in f for f in result.findings)


def test_punycode_url_is_flagged():
    result = analyze_input(AnalysisRequest(
        content="https://xn--pple-43d.com",
        content_type="url",
    ))
    assert result.risk_level == "high"
    assert any("punycode" in f for f in result.findings)
    assert any("homograph" in f for f in result.findings)


def test_benign_message_is_low_risk():
    result = analyze_input(AnalysisRequest(
        content="Good morning! Let's meet for coffee tomorrow at 10am.",
        content_type="message",
    ))
    assert result.risk_level == "low"
    assert result.score == 0


def test_blank_or_whitespace_content_rejected():
    with pytest.raises(ValidationError):
        AnalysisRequest(content="   \t\n  ", content_type="message")


def test_oversized_content_rejected():
    with pytest.raises(ValidationError):
        AnalysisRequest(content="a" * 10001, content_type="message")


def test_invalid_content_type_rejected():
    with pytest.raises(ValidationError):
        AnalysisRequest(content="hello", content_type="sms")  # type: ignore[arg-type]
