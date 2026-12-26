import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.schemas import AnalysisRequest
from app.services.analyzer import _deduplicate_findings, analyze_input
from app.services.findings import Finding
from app.services.message_analyzer import extract_urls

client = TestClient(app)


# --- 1. IPv4, IPv6, and obfuscated IP detection ---


@pytest.mark.parametrize(
    "ip_url,expected_snippet",
    [
        ("https://192.168.1.1/login", "IPv4"),
        ("https://8.8.8.8/dns", "IPv4"),
        ("https://[::1]/admin", "IPv6"),
        ("https://[2001:db8::1]/login", "IPv6"),
        ("http://2130706433/login", "obfuscated"),
        ("http://0x7f000001/", "obfuscated"),
        ("http://0177.0.0.1/", "non-standard"),
    ],
)
def test_ip_address_variants_detected(ip_url, expected_snippet):
    result = analyze_input(AnalysisRequest(content=ip_url, content_type="url"))
    assert result.risk_level in {"medium", "high"}
    assert any(expected_snippet in f for f in result.findings)


# --- 2. Userinfo (@) authority deception ---


def test_userinfo_in_url_is_flagged_medium():
    result = analyze_input(AnalysisRequest(content="https://user@example.org", content_type="url"))
    assert result.risk_level == "medium"
    assert any("@" in f for f in result.findings)


def test_brand_or_domain_in_userinfo_is_high_risk():
    result = analyze_input(
        AnalysisRequest(content="https://paypal.com@evil.example/login", content_type="url")
    )
    assert result.risk_level == "high"
    assert result.score >= 70
    assert any("deception" in f for f in result.findings)


# --- 3. Unicode, punycode, and homograph attacks ---


def test_mixed_script_punycode_homograph_is_high_risk():
    # xn--pple-43d decodes to Cyrillic 'а' + Latin 'pple'
    result = analyze_input(AnalysisRequest(content="https://xn--pple-43d.com", content_type="url"))
    assert result.risk_level == "high"
    assert any("homograph" in f for f in result.findings)
    assert any("punycode" in f for f in result.findings)


def test_single_script_latin_punycode_is_medium_not_homograph():
    # xn--bcher-kva decodes to pure Latin 'bücher'
    result = analyze_input(AnalysisRequest(content="https://xn--bcher-kva.de", content_type="url"))
    assert result.risk_level == "medium"
    assert any("punycode" in f for f in result.findings)
    assert not any("homograph" in f for f in result.findings)


def test_raw_unicode_mixed_script_homograph_is_high_risk():
    result = analyze_input(AnalysisRequest(content="https://p\u0430ypal.com", content_type="url"))
    assert result.risk_level == "high"
    assert any("homograph" in f for f in result.findings)
    assert any("lookalike" in f for f in result.findings)


def test_pure_cyrillic_brand_homograph_is_high_risk():
    # All Cyrillic lookalikes: аррӏе.com
    result = analyze_input(
        AnalysisRequest(content="https://\u0430\u0440\u0440\u04cf\u0435.com", content_type="url")
    )
    assert result.risk_level == "high"
    assert any("confusable" in f for f in result.findings)


# --- 4. Legitimate domains vs spoofed brands ---


@pytest.mark.parametrize(
    "legit_url",
    [
        "https://www.google.co.uk/search?q=test",
        "https://login.microsoft.com/common",
        "https://paypal.microsoft.com/info",
        "https://www.amazon.co.uk/dp/B08",
        "https://www.paypal.com/myaccount",
        "https://pineapple.com",
        "https://example.org",
    ],
)
def test_legitimate_and_unrelated_domains_are_low_risk(legit_url):
    result = analyze_input(AnalysisRequest(content=legit_url, content_type="url"))
    assert result.risk_level == "low"
    assert result.score == 0


@pytest.mark.parametrize(
    "spoof_url",
    [
        "https://evilpaypal.com/login",
        "https://paypal-secure-login.com",
        "https://paypal.com.evil.example/login",
        "https://paypa1.com/login",
        "https://g00gle.com",
        "https://apple-id-verify.net",
        "https://google.evil-site.xyz",
    ],
)
def test_brand_spoofing_domains_are_high_risk(spoof_url):
    result = analyze_input(AnalysisRequest(content=spoof_url, content_type="url"))
    assert result.risk_level == "high"
    assert result.score >= 50
    assert any(
        term in f.lower() for f in result.findings for term in ("brand", "official", "lookalike", "mimics")
    )


# --- 5. URL shortener subdomains ---


@pytest.mark.parametrize(
    "short_url",
    [
        "https://bit.ly/abc123",
        "https://www.bit.ly/abc123",
        "https://go.tinyurl.com/promo",
        "https://sub.t.co/xyz",
    ],
)
def test_url_shortener_and_subdomains_detected(short_url):
    result = analyze_input(AnalysisRequest(content=short_url, content_type="url"))
    assert result.risk_level == "medium"
    assert any("link-shortening" in f for f in result.findings)


# --- 6. Dangerous and unsupported URL schemes ---


@pytest.mark.parametrize(
    "dangerous_url",
    [
        "javascript:alert(1)",
        "java\tscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "vbscript:msgbox(1)",
        "blob:https://example.org/1234",
    ],
)
def test_dangerous_schemes_are_high_risk(dangerous_url):
    result = analyze_input(AnalysisRequest(content=dangerous_url, content_type="url"))
    assert result.risk_level == "high"
    assert result.score >= 80
    assert any("dangerous" in f.lower() for f in result.findings)


@pytest.mark.parametrize(
    "unsupported_url,expected_level",
    [
        ("ftp://files.example.org/pub", "medium"),
        ("smb://server.example.org/share", "medium"),
        ("mailto:test@example.org", "medium"),
    ],
)
def test_unsupported_schemes_are_flagged(unsupported_url, expected_level):
    result = analyze_input(AnalysisRequest(content=unsupported_url, content_type="url"))
    assert result.risk_level == expected_level
    assert any("scheme" in f.lower() for f in result.findings)


# --- 7. Malformed URLs & normalization ---


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://[::1",
        "https://[invalid]/path",
        "http://example.com:99999",
        "https://example.com:notaport",
        "http://",
        "http:example.com",
        "https://..example.com",
        "https://-bad.example.com",
        "https://exa mple.com",
    ],
)
def test_malformed_urls_handled_without_crash(bad_url):
    result = analyze_input(AnalysisRequest(content=bad_url, content_type="url"))
    assert result.risk_level in {"medium", "high"}
    assert 0 <= result.score <= 100


def test_trailing_dot_hostname_normalized():
    result = analyze_input(AnalysisRequest(content="https://www.google.co.uk./search", content_type="url"))
    assert result.risk_level == "low"


# --- 8. Message analysis, embedded URLs, false positives, deduplication ---


def test_footprint_does_not_trigger_otp_false_positive():
    result = analyze_input(
        AnalysisRequest(
            content="Please reduce your carbon footprint this year.",
            content_type="message",
        )
    )
    assert result.risk_level == "low"
    assert result.score == 0


def test_single_otp_not_double_counted():
    result = analyze_input(AnalysisRequest(content="Your otp is ready", content_type="message"))
    assert result.risk_level == "medium"
    assert result.score == 30
    assert len(result.findings) == 1


def test_multiple_urgency_words_not_double_counted():
    result = analyze_input(
        AnalysisRequest(content="Urgent! Act now immediately — final notice!", content_type="message")
    )
    assert result.risk_level == "medium"
    assert result.score == 25
    assert len(result.findings) == 1


def test_deduplicate_findings_keeps_highest_weight():
    deduped = _deduplicate_findings(
        [
            Finding(code="dup", weight=10, message="low"),
            Finding(code="dup", weight=40, message="high"),
            Finding(code="other", weight=20, message="mid"),
        ]
    )
    assert len(deduped) == 2
    assert deduped[0].code == "dup" and deduped[0].weight == 40
    assert deduped[1].code == "other"


def test_embedded_phishing_url_in_message_is_analyzed():
    result = analyze_input(
        AnalysisRequest(
            content="Click here: https://evilpaypal.com/login to verify your account",
            content_type="message",
        )
    )
    assert result.risk_level == "high"
    assert result.score >= 80
    assert any("evilpaypal.com" in f for f in result.findings)


def test_embedded_shortener_in_message_is_analyzed():
    result = analyze_input(
        AnalysisRequest(
            content="See details at www.bit.ly/abc and act now",
            content_type="message",
        )
    )
    assert result.risk_level == "high"
    assert any("link-shortening" in f for f in result.findings)


def test_embedded_dangerous_scheme_in_message_is_high_risk():
    result = analyze_input(
        AnalysisRequest(content="Run this: javascript:alert(1)", content_type="message")
    )
    assert result.risk_level == "high"
    assert result.score >= 80


def test_repeated_embedded_http_links_do_not_stack_score():
    result = analyze_input(
        AnalysisRequest(
            content="Visit http://a.example.org and http://b.example.org and http://c.example.org",
            content_type="message",
        )
    )
    assert result.risk_level == "medium"
    assert result.score == 22
    assert len(result.findings) == 1


@pytest.mark.parametrize(
    "email_text",
    [
        "Email support@example.org for help",
        "Email john.doe@sub.example.org for help",
        "Contact admin@mail.google.co.uk today",
    ],
)
def test_email_addresses_are_not_extracted_as_urls(email_text):
    assert extract_urls(email_text) == []
    result = analyze_input(AnalysisRequest(content=email_text, content_type="message"))
    assert result.risk_level == "low"
    assert result.score == 0


def test_extract_urls_preserves_userinfo_url():
    extracted = extract_urls("Careful with https://paypal.com@evil.example/login please")
    assert extracted == ["https://paypal.com@evil.example/login"]


def test_api_response_schema_compatibility():
    response = client.post(
        "/api/analyze",
        json={"content": "https://evilpaypal.com/login", "content_type": "url"},
    )
    assert response.status_code == 200
    data = response.json()
    assert set(data.keys()) == {
        "risk_level",
        "score",
        "findings",
        "disclaimer",
        "analysis_mode",
        "heuristic_score",
        "ml_signal",
        "factors",
        "model_version",
        "threat_intel",
    }
    assert data["risk_level"] == "high"
    assert isinstance(data["score"], int) and 0 <= data["score"] <= 100
    assert isinstance(data["findings"], list) and len(data["findings"]) >= 1
    assert isinstance(data["disclaimer"], str) and data["disclaimer"]
    assert data["analysis_mode"] == "heuristic_only"
    assert isinstance(data["heuristic_score"], int) and 0 <= data["heuristic_score"] <= 100
    assert isinstance(data["ml_signal"], dict)
    assert data["ml_signal"]["status"] == "disabled"
    assert isinstance(data["factors"], list) and len(data["factors"]) >= 1
    assert data["model_version"] is None


def test_api_embedded_url_and_homograph_end_to_end():
    response = client.post(
        "/api/analyze",
        json={"content": "Urgent! Login at https://p\u0430ypal.com now", "content_type": "message"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_level"] == "high"
    assert any("homograph" in f for f in data["findings"])
