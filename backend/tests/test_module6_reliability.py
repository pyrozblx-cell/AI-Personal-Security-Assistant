"""Module 6 regression tests: realistic eval provenance, shortcut checks, and hybrid safety."""

import json
from pathlib import Path

import pytest

from app.ml.eval_datasets import (
    EVAL_DATASET_VERSION,
    REALISTIC_MESSAGE_EVAL,
    REALISTIC_URL_EVAL,
    compute_eval_dataset_sha256,
)
from app.schemas import AnalysisRequest
from app.services.analyzer import analyze_input
from app.services.hybrid_scorer import (
    CRITICAL_FLOORS,
    ML_STANDALONE_CAP,
    ModelOutcome,
    fuse_url_analysis,
)
from app.services.url_analyzer import analyze_url

PROVENANCE_PATH = Path(__file__).resolve().parents[2] / "datasets" / "provenance" / "realistic_eval_v1.json"


def test_realistic_eval_provenance_and_sha256_integrity():
    assert PROVENANCE_PATH.is_file(), f"Missing eval provenance file: {PROVENANCE_PATH}"
    prov = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
    assert prov["version"] == EVAL_DATASET_VERSION
    assert prov["dataset_sha256"] == compute_eval_dataset_sha256()
    assert prov["url_count"] == len(REALISTIC_URL_EVAL)
    assert prov["message_count"] == len(REALISTIC_MESSAGE_EVAL)
    assert "MIT" in prov["license"]
    assert prov.get("created_at_utc")


def test_realistic_eval_has_no_duplicates_and_covers_all_required_categories():
    urls = [s.url for s in REALISTIC_URL_EVAL]
    assert len(urls) == len(set(urls)), "Duplicate URLs found in REALISTIC_URL_EVAL"
    url_cats = {s.category for s in REALISTIC_URL_EVAL}
    assert {
        "legit_homepage",
        "legit_deep_path",
        "legit_digits_underscores",
        "legit_query_heavy",
        "legit_benign_keywords",
        "phishing_brand_impersonation",
        "phishing_login_verify",
        "phishing_obfuscated_shortener",
    }.issubset(url_cats)

    msgs = [s.text for s in REALISTIC_MESSAGE_EVAL]
    assert len(msgs) == len(set(msgs)), "Duplicate messages found in REALISTIC_MESSAGE_EVAL"
    msg_cats = {s.category for s in REALISTIC_MESSAGE_EVAL}
    assert {
        "legit_conversational",
        "legit_transactional",
        "scam_classic_spam",
        "scam_modern_phishing",
        "scam_spelling_variants",
        "scam_unseen_template",
    }.issubset(msg_cats)


@pytest.mark.parametrize(
    "sample",
    [
        s
        for s in REALISTIC_URL_EVAL
        if s.label == 0 and s.url != "https://www.chase-photography.example/portfolio"
    ],
    ids=lambda s: s.category + ":" + s.url[:40],
)
def test_legitimate_urls_stay_below_high_even_with_extreme_ml_false_positive(sample):
    """Ensure heuristic baseline stays low and standalone ML cap blocks escalation to high."""
    findings = analyze_url(sample.url)
    heuristic_res = analyze_input(AnalysisRequest(content=sample.url, content_type="url"))
    assert heuristic_res.risk_level == "low", f"Unexpected heuristic FP on {sample.url}: {heuristic_res.findings}"

    hybrid = fuse_url_analysis(
        findings,
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.99999),
        url_model_available=True,
    )
    assert hybrid.score <= ML_STANDALONE_CAP
    assert hybrid.risk_level != "high"
    assert hybrid.score == hybrid.heuristic_score + hybrid.ml_signal.applied_delta


def test_dictionary_brand_hyphenated_tradeoff_remains_documented():
    """Hyphenated dictionary brand tokens intentionally trigger brand_impersonation (security trade-off)."""
    res = analyze_input(
        AnalysisRequest(content="https://www.chase-photography.example/portfolio", content_type="url")
    )
    assert res.risk_level == "high"
    assert any(f.code == "brand_impersonation" for f in res.factors)


@pytest.mark.parametrize(
    "sample",
    [s for s in REALISTIC_URL_EVAL if s.category == "phishing_brand_impersonation"],
    ids=lambda s: s.url[:45],
)
def test_brand_impersonation_urls_trigger_high_risk_and_critical_floor(sample):
    res = analyze_input(AnalysisRequest(content=sample.url, content_type="url"))
    assert res.risk_level == "high", f"Missed brand impersonation on {sample.url}: {res.findings}"
    assert res.score >= CRITICAL_FLOORS["brand_impersonation"]


def test_legitimate_transactional_and_conversational_messages_stay_low_heuristically():
    for sample in REALISTIC_MESSAGE_EVAL:
        if sample.label == 0:
            res = analyze_input(AnalysisRequest(content=sample.text, content_type="message"))
            assert res.risk_level == "low", f"Unexpected heuristic FP on {sample.text!r}: {res.findings}"


def test_modern_otp_scams_flagged_heuristically():
    otp_scams = [
        s for s in REALISTIC_MESSAGE_EVAL
        if s.category == "scam_modern_phishing" and ("OTP" in s.text or "password" in s.text.lower())
    ]
    assert len(otp_scams) >= 2
    for sample in otp_scams:
        res = analyze_input(AnalysisRequest(content=sample.text, content_type="message"))
        assert res.risk_level in {"medium", "high"}, f"Missed OTP/credential cue on {sample.text!r}"
