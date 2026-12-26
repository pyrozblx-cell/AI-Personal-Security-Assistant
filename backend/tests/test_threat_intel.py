"""Tests for Module 7 threat intelligence (offline indicators, caching, providers, failure modes)."""

import io
import json
import urllib.error
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.services.threat_intel import (
    CustomJsonIntelProvider,
    IntelResult,
    ThreatIntelCache,
    ThreatIntelService,
    VirusTotalDomainProvider,
    _damerau_levenshtein,
    detect_local_intel_indicators,
)


def test_damerau_levenshtein_detects_transposition_and_substitution():
    assert _damerau_levenshtein("payapl", "paypal") == 1
    assert _damerau_levenshtein("gogle", "google") == 1
    assert _damerau_levenshtein("netflx", "netflix") == 1
    assert _damerau_levenshtein("wikipedia", "paypal") == 3


def test_local_intel_detects_typosquatting_shortener_and_entropy():
    assert any("typosquatting" in x for x in detect_local_intel_indicators("payapl.com"))
    assert any("typosquatting" in x for x in detect_local_intel_indicators("gogle.com"))
    assert any("shortener" in x for x in detect_local_intel_indicators("bit.ly"))
    assert any("entropy" in x for x in detect_local_intel_indicators("x9k2m7q4w8z3p5v1.example"))
    # Official brand domain must NOT trigger typosquatting.
    assert detect_local_intel_indicators("paypal.com") == []
    assert detect_local_intel_indicators("google.co.uk") == []
    # Short dictionary words excluded from edit-distance noise.
    assert detect_local_intel_indicators("maple.org") == []


def test_cache_hashes_keys_and_enforces_max_entries_and_ttl():
    cache = ThreatIntelCache(ttl_seconds=60, max_entries=2)
    cache.put("one.example", IntelResult(source="test", status="clean"))
    cache.put("two.example", IntelResult(source="test", status="suspicious"))
    assert "one.example" not in cache._store
    hit = cache.get("one.example")
    assert hit is not None and hit.cached is True
    # Adding third entry evicts LRU ("two.example").
    cache.put("three.example", IntelResult(source="test", status="malicious"))
    assert cache.get("two.example") is None
    assert cache.get("three.example") is not None


def test_providers_require_https_base_url():
    with pytest.raises(ValueError, match="HTTPS"):
        VirusTotalDomainProvider(api_key="k", base_url="http://insecure.example")
    with pytest.raises(ValueError, match="HTTPS"):
        CustomJsonIntelProvider(base_url="http://insecure.example")


def test_virustotal_provider_handles_malicious_timeout_http_errors_and_bad_json():
    provider = VirusTotalDomainProvider(api_key="secret-api-key-xyz", timeout_seconds=1.0)

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    good_payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 50},
                "creation_date": 1_700_000_000,
            }
        }
    }
    with patch("urllib.request.urlopen", return_value=_Resp(json.dumps(good_payload).encode())):
        res = provider.lookup_domain("evil.example")
    assert res.status == "malicious"
    assert res.domain_age_days is not None and res.domain_age_days >= 0
    assert "secret-api-key-xyz" not in json.dumps(res.__dict__)

    with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
        res = provider.lookup_domain("evil.example")
    assert res.status == "timeout"
    assert "unknown" in res.summary.lower()

    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.HTTPError("https://x", 429, "Too Many", {}, None),
    ):
        assert provider.lookup_domain("evil.example").status == "rate_limited"

    with patch("urllib.request.urlopen", return_value=_Resp(b"{not-json")):
        assert provider.lookup_domain("evil.example").status == "error"

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
        assert provider.lookup_domain("evil.example").status == "unavailable"


def test_custom_json_provider_handles_valid_and_malformed_responses():
    provider = CustomJsonIntelProvider(base_url="https://intel.example/check", api_key="tok-999")

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with patch(
        "urllib.request.urlopen",
        return_value=_Resp(json.dumps({"status": "clean", "reputation_score": 0.05, "domain_age_days": 500}).encode()),
    ):
        res = provider.lookup_domain("safe.example")
    assert res.status == "clean" and res.domain_age_days == 500 and res.reputation_score == 0.05

    with patch(
        "urllib.request.urlopen",
        return_value=_Resp(json.dumps({"status": "bogus"}).encode()),
    ):
        assert provider.lookup_domain("safe.example").status == "error"


def test_service_caches_valid_results_skips_bad_input_and_rate_limits():
    calls = 0

    class _StubProvider:
        name = "stub"

        def lookup_domain(self, registered_domain: str) -> IntelResult:
            nonlocal calls
            calls += 1
            return IntelResult(source="stub", status="suspicious", summary="flagged")

    svc = ThreatIntelService(
        Settings(enable_threat_intel=True, threat_intel_rate_limit_requests=1),
        provider=_StubProvider(),
    )
    assert svc.analyze_url("javascript:alert(1)").status == "skipped_invalid_input"
    assert svc.analyze_url("http://192.0.2.1/login").status == "skipped_invalid_input"
    assert calls == 0

    first = svc.analyze_url("https://alpha.example")
    assert first.status == "suspicious" and first.cached is False
    second = svc.analyze_url("https://alpha.example")
    assert second.status == "suspicious" and second.cached is True
    assert calls == 1

    # Second uncached domain exceeds provider rate limit (1/min).
    third = svc.analyze_url("https://beta.example")
    assert third.status == "rate_limited"


def test_api_threat_intel_stays_separate_from_score_and_hides_api_keys():
    settings = Settings(
        app_env="test",
        enable_threat_intel=True,
        threat_intel_provider="local_only",
        threat_intel_api_key="super-secret-vt-key-should-never-leak",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert health["threat_intel_status"] == {"enabled": True, "provider": "local_only"}
        assert "super-secret-vt-key" not in json.dumps(health)

        res = client.post("/api/analyze", json={"content": "https://payapl.com", "content_type": "url"})
        assert res.status_code == 200
        data = res.json()
        # Threat intel is reported separately and must NOT mutate heuristic/hybrid score.
        assert data["score"] == data["heuristic_score"]
        assert data["threat_intel"]["status"] == "suspicious"
        assert any("typosquatting" in x for x in data["threat_intel"]["indicators"])
        assert "super-secret-vt-key" not in json.dumps(data)
