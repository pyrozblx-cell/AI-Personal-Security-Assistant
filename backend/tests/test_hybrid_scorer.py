import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.services.findings import Finding
from app.services.hybrid_scorer import (
    CRITICAL_FLOORS,
    ModelOutcome,
    fuse_message_analysis,
    fuse_url_analysis,
)


def _assert_invariants(result) -> None:
    sig = result.ml_signal
    assert 0 <= result.heuristic_score <= 100
    assert 0 <= result.score <= 100
    assert result.score >= result.heuristic_score
    assert sig.ml_applied_delta >= 0
    assert sig.floor_adjustment >= 0
    assert sig.applied_delta == sig.ml_applied_delta + sig.floor_adjustment
    assert result.score == result.heuristic_score + sig.applied_delta
    # Must never describe scores as real-world probabilities of fraud.
    assert "not a real-world probability of fraud" in result.disclaimer.lower() or (
        "not a probability of fraud" in result.disclaimer.lower()
    )


# --- 1. Approved 15 worked examples ---


def test_url_worked_examples():
    # Ex 1: Benign https://example.org, p=0.04
    r1 = fuse_url_analysis(
        [],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.04),
        url_model_available=True,
    )
    _assert_invariants(r1)
    assert (r1.heuristic_score, r1.ml_signal.ml_applied_delta, r1.score, r1.risk_level) == (0, 0, 0, "low")

    # Ex 2: Dead-zone boundary p=0.35
    r2 = fuse_url_analysis(
        [],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.35),
        url_model_available=True,
    )
    _assert_invariants(r2)
    assert (r2.score, r2.risk_level, r2.ml_signal.url_model.band) == (0, "low", "moderate")

    # Ex 3: Uncertain p=0.50 -> 11 (low)
    r3 = fuse_url_analysis(
        [],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.50),
        url_model_available=True,
    )
    _assert_invariants(r3)
    assert (r3.score, r3.risk_level, r3.ml_signal.ml_applied_delta) == (11, "low", 11)

    # Ex 4: Novel HTTPS phish p=0.92 -> 42 (medium)
    r4 = fuse_url_analysis(
        [],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.92),
        url_model_available=True,
    )
    _assert_invariants(r4)
    assert (r4.score, r4.risk_level, r4.ml_signal.ml_applied_delta) == (42, "medium", 42)

    # Ex 5: Max standalone boundary p=1.00 -> 48 (medium, strictly < 50)
    r5 = fuse_url_analysis(
        [],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=1.00),
        url_model_available=True,
    )
    _assert_invariants(r5)
    assert (r5.score, r5.risk_level, r5.ml_signal.ml_applied_delta) == (48, "medium", 48)

    # Ex 6: Benign HTTP URL (non_https only), p=0.98 -> HTTP-only skew guard caps delta at 8
    r6 = fuse_url_analysis(
        [Finding("non_https", 22, "The URL does not use HTTPS.")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.98),
        url_model_available=True,
    )
    _assert_invariants(r6)
    assert (r6.heuristic_score, r6.ml_signal.ml_applied_delta, r6.score, r6.risk_level) == (22, 8, 30, "medium")
    assert r6.ml_signal.skew_guard_applied is True

    # Ex 7: https://evilpaypal.com/login, p=0.96 -> 55 + 14 = 69 (high)
    r7 = fuse_url_analysis(
        [Finding("brand_impersonation", 55, "Brand impersonation")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.96),
        url_model_available=True,
    )
    _assert_invariants(r7)
    assert (r7.heuristic_score, r7.ml_signal.ml_applied_delta, r7.score, r7.risk_level) == (55, 14, 69, "high")
    assert r7.ml_signal.overlap_ratio == 1.0
    assert r7.ml_signal.skew_guard_applied is False

    # Ex 8: javascript:alert(1) while model loaded -> skipped_invalid_input
    r8 = fuse_url_analysis(
        [Finding("dangerous_scheme", 80, "Dangerous scheme")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.99),
        url_model_available=True,
    )
    _assert_invariants(r8)
    assert (r8.score, r8.risk_level, r8.analysis_mode) == (80, "high", "heuristic_only")
    assert r8.ml_signal.status == "skipped_invalid_input"
    assert r8.ml_signal.url_model.status == "skipped_invalid_input"
    assert r8.model_version is None

    # Ex 9: javascript:alert(1) while model NEVER loaded -> top skipped, individual unavailable
    r9 = fuse_url_analysis(
        [Finding("dangerous_scheme", 80, "Dangerous scheme")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="unavailable"),
        url_model_available=False,
    )
    _assert_invariants(r9)
    assert (r9.score, r9.risk_level, r9.analysis_mode) == (80, "high", "heuristic_only")
    assert r9.ml_signal.status == "skipped_invalid_input"
    assert r9.ml_signal.url_model.status == "unavailable"
    assert r9.model_version is None

    # Ex 10: Homograph evasion p=0.05 -> floor 65 preserved, score stays 100
    r10 = fuse_url_analysis(
        [
            Finding("unicode_homograph", 65, "Homograph"),
            Finding("brand_impersonation", 55, "Brand"),
            Finding("non_ascii_host", 22, "Non-ASCII"),
        ],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.05),
        url_model_available=True,
    )
    _assert_invariants(r10)
    assert (r10.heuristic_score, r10.ml_signal.ml_applied_delta, r10.score, r10.risk_level) == (100, 0, 100, "high")


def test_message_worked_examples_and_boundaries():
    # Ex 11: embedded_url:brand_impersonation (55) + account_threat (26), p_msg=0.59, url_model unavailable
    r11 = fuse_message_analysis(
        [
            Finding("embedded_url:brand_impersonation", 55, "Brand in embedded link"),
            Finding("account_threat", 26, "Account threat"),
        ],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=0.59),
        embedded_url_outcome=ModelOutcome(status="unavailable"),
    )
    _assert_invariants(r11)
    assert r11.heuristic_score == 81
    assert r11.ml_signal.overlap_ratio == 0.321  # embedded_url:* excluded from message overlap!
    assert r11.ml_signal.ml_applied_delta == 14
    assert r11.ml_signal.floor_adjustment == 0
    assert r11.ml_signal.applied_delta == 14
    assert r11.score == 95
    assert r11.analysis_mode == "hybrid_partial_ml"
    assert r11.ml_signal.status == "partial"
    assert r11.ml_signal.embedded_url_model.status == "unavailable"
    assert r11.model_version == "msg-v1.0.0"

    # Ex 12: Clean msg + embedded_url_present (10), p_msg=0.08, p_url=0.92 (supporting warning only!)
    r12 = fuse_message_analysis(
        [Finding("embedded_url_present", 10, "Contains 1 link")],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=0.08),
        embedded_url_outcome=ModelOutcome(
            status="evaluated",
            model_version="url-v1.0.0",
            raw_score=0.92,
            evaluated_url_count=1,
            skipped_url_count=0,
        ),
    )
    _assert_invariants(r12)
    assert (r12.heuristic_score, r12.ml_signal.ml_applied_delta, r12.score, r12.risk_level) == (10, 0, 10, "low")
    assert r12.analysis_mode == "hybrid_heuristic_ml"
    assert r12.ml_signal.status == "evaluated"
    assert r12.ml_signal.embedded_url_model.max_raw_score == 0.92
    assert r12.ml_signal.embedded_url_warning is not None
    assert "does NOT confirm phishing" in r12.ml_signal.embedded_url_warning
    assert "NOT included in the message risk score" in r12.ml_signal.embedded_url_warning
    assert "10/100" in r12.ml_signal.embedded_url_warning
    supporting = [f for f in r12.factors if f.code == "ml_embedded_url_supporting"]
    assert len(supporting) == 1 and supporting[0].contribution == 0
    assert r12.model_version == "msg-v1.0.0+url-v1.0.0"

    # Ex 13: Boundary info-only H=60 (> 48), p=1.00 -> max(0, 48 - 60) = 0
    r13 = fuse_message_analysis(
        [
            Finding("embedded_url_present", 50, "Info A"),
            Finding("embedded_url_truncated", 10, "Info B"),
        ],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=1.00),
        embedded_url_outcome=ModelOutcome(status="skipped_no_urls"),
    )
    _assert_invariants(r13)
    assert (r13.heuristic_score, r13.ml_signal.ml_applied_delta, r13.score) == (60, 0, 60)

    # Ex 14: Clamp boundary H=90, p=0.96, r=1.0 -> delta_guarded=14, clamped ml_applied_delta=10
    r14 = fuse_url_analysis(
        [
            Finding("userinfo_in_url", 45, "Userinfo"),
            Finding("ip_address_host", 45, "Obfuscated IP"),
        ],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.96),
        url_model_available=True,
    )
    _assert_invariants(r14)
    assert (r14.heuristic_score, r14.ml_signal.ml_applied_delta, r14.score) == (90, 10, 100)


# --- 2. Synthetic standalone critical floor arithmetic (Ex 15) ---


@pytest.mark.parametrize(
    "raw_score,expected_ml_delta,expected_floor_adj,expected_applied",
    [
        (0.00, 0, 45, 45),
        (0.90, 41, 4, 45),
    ],
)
def test_standalone_deceptive_userinfo_floor_arithmetic(
    raw_score, expected_ml_delta, expected_floor_adj, expected_applied
):
    result = fuse_url_analysis(
        [Finding("deceptive_userinfo", 25, "Deceptive userinfo")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=raw_score),
        url_model_available=True,
    )
    _assert_invariants(result)
    assert result.heuristic_score == 25
    assert result.score == 70
    assert result.risk_level == "high"
    assert result.ml_signal.ml_applied_delta == expected_ml_delta
    assert result.ml_signal.floor_adjustment == expected_floor_adj
    assert result.ml_signal.applied_delta == expected_applied
    floor_factors = [f for f in result.factors if f.code == "critical_floor_adjustment"]
    assert len(floor_factors) == 1
    assert floor_factors[0].source == "heuristic"
    assert floor_factors[0].contribution == expected_floor_adj
    assert "not an ML contribution" in floor_factors[0].message


@pytest.mark.parametrize("code,floor", list(CRITICAL_FLOORS.items()))
def test_all_critical_floors_cannot_be_lowered_by_zero_ml(code, floor):
    for prefix in ("", "embedded_url:"):
        findings = [Finding(prefix + code, 10, "Critical")]
        res = (
            fuse_url_analysis(
                findings,
                enable_ml=True,
                url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.0),
                url_model_available=True,
            )
            if not prefix
            else fuse_message_analysis(
                findings,
                enable_ml=True,
                message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=0.0),
                embedded_url_outcome=ModelOutcome(status="skipped_no_urls"),
            )
        )
        _assert_invariants(res)
        assert res.score >= floor
        assert res.risk_level == "high"


# --- 3. Complete URL status precedence truth table (all 7 rows) ---


@pytest.mark.parametrize(
    "enable_ml,bypass,available,outcome_status,exp_indiv,exp_top,exp_mode,exp_ver",
    [
        (False, False, False, "disabled", "disabled", "disabled", "heuristic_only", None),
        (False, True, False, "disabled", "disabled", "disabled", "heuristic_only", None),
        (True, True, True, "evaluated", "skipped_invalid_input", "skipped_invalid_input", "heuristic_only", None),
        (True, True, False, "unavailable", "unavailable", "skipped_invalid_input", "heuristic_only", None),
        (True, False, True, "evaluated", "evaluated", "evaluated", "hybrid_heuristic_ml", "url-v1.0.0"),
        (True, False, True, "inference_error", "inference_error", "inference_error", "heuristic_only", None),
        (True, False, False, "unavailable", "unavailable", "unavailable", "heuristic_only", None),
    ],
)
def test_url_status_truth_table(
    enable_ml, bypass, available, outcome_status, exp_indiv, exp_top, exp_mode, exp_ver
):
    findings = [Finding("malformed_url", 30, "Malformed")] if bypass else []
    outcome = ModelOutcome(
        status=outcome_status,
        model_version="url-v1.0.0" if outcome_status == "evaluated" else None,
        raw_score=0.40 if outcome_status == "evaluated" else None,
    )
    res = fuse_url_analysis(findings, enable_ml=enable_ml, url_outcome=outcome, url_model_available=available)
    _assert_invariants(res)
    assert res.ml_signal.url_model.status == exp_indiv
    assert res.ml_signal.status == exp_top
    assert res.analysis_mode == exp_mode
    assert res.model_version == exp_ver


# --- 4. Complete message status precedence truth table (all 13 rows) ---


@pytest.mark.parametrize(
    "enable_ml,msg_st,emb_st,exp_top,exp_mode,exp_ver",
    [
        (False, "disabled", "disabled", "disabled", "heuristic_only", None),
        (True, "evaluated", "evaluated", "evaluated", "hybrid_heuristic_ml", "msg-v1.0.0+url-v1.0.0"),
        (True, "evaluated", "skipped_no_urls", "evaluated", "hybrid_heuristic_ml", "msg-v1.0.0"),
        (True, "evaluated", "skipped_invalid_input", "evaluated", "hybrid_heuristic_ml", "msg-v1.0.0"),
        (True, "evaluated", "unavailable", "partial", "hybrid_partial_ml", "msg-v1.0.0"),
        (True, "evaluated", "inference_error", "partial", "hybrid_partial_ml", "msg-v1.0.0"),
        (True, "unavailable", "evaluated", "partial", "hybrid_partial_ml", "url-v1.0.0"),
        (True, "inference_error", "evaluated", "partial", "hybrid_partial_ml", "url-v1.0.0"),
        (True, "inference_error", "skipped_no_urls", "inference_error", "heuristic_only", None),
        (True, "inference_error", "unavailable", "inference_error", "heuristic_only", None),
        (True, "unavailable", "unavailable", "unavailable", "heuristic_only", None),
        (True, "unavailable", "skipped_no_urls", "unavailable", "heuristic_only", None),
        (True, "unavailable", "skipped_invalid_input", "unavailable", "heuristic_only", None),
    ],
)
def test_message_status_truth_table(enable_ml, msg_st, emb_st, exp_top, exp_mode, exp_ver):
    msg_out = ModelOutcome(
        status=msg_st,
        model_version="msg-v1.0.0" if msg_st == "evaluated" else None,
        raw_score=0.20 if msg_st == "evaluated" else None,
    )
    emb_out = ModelOutcome(
        status=emb_st,
        model_version="url-v1.0.0" if emb_st == "evaluated" else None,
        raw_score=0.20 if emb_st == "evaluated" else None,
        evaluated_url_count=1 if emb_st == "evaluated" else 0,
        skipped_url_count=1 if emb_st == "skipped_invalid_input" else 0,
    )
    res = fuse_message_analysis([], enable_ml=enable_ml, message_outcome=msg_out, embedded_url_outcome=emb_out)
    _assert_invariants(res)
    assert res.ml_signal.status == exp_top
    assert res.analysis_mode == exp_mode
    assert res.model_version == exp_ver
    # Individual model statuses remain authoritative.
    assert res.ml_signal.message_model.status == msg_st
    assert res.ml_signal.embedded_url_model.status == emb_st


# --- 5. Extra edge cases: HTTP guard scoping, embedded URL count, zero heavy imports ---


def test_http_skew_guard_does_not_apply_when_other_findings_present():
    res = fuse_url_analysis(
        [
            Finding("non_https", 22, "No HTTPS"),
            Finding("url_shortener", 28, "Shortener"),
        ],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=0.98),
        url_model_available=True,
    )
    _assert_invariants(res)
    assert res.ml_signal.skew_guard_applied is False
    assert res.ml_signal.ml_applied_delta == 14  # round(0.30 * 47) = 14 (not capped at 8)
    assert res.score == 64


def test_embedded_url_score_never_adds_to_message_score_even_when_msg_model_unavailable():
    res = fuse_message_analysis(
        [Finding("embedded_url_present", 10, "Link present")],
        enable_ml=True,
        message_outcome=ModelOutcome(status="unavailable"),
        embedded_url_outcome=ModelOutcome(
            status="evaluated",
            model_version="url-v1.0.0",
            raw_score=0.99,
            evaluated_url_count=2,
            skipped_url_count=1,
        ),
    )
    _assert_invariants(res)
    assert res.score == 10
    assert res.ml_signal.ml_applied_delta == 0
    assert res.analysis_mode == "hybrid_partial_ml"
    assert res.ml_signal.status == "partial"
    assert res.ml_signal.embedded_url_model.evaluated_url_count == 2
    assert res.ml_signal.embedded_url_model.skipped_url_count == 1
    assert res.ml_signal.embedded_url_warning is not None


def test_hybrid_scorer_module_imports_zero_heavy_ml_libraries():
    backend_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(backend_dir)
    code = (
        "import sys, app.services.hybrid_scorer; "
        "heavy = [m for m in ('pandas', 'numpy', 'sklearn', 'skops') if m in sys.modules]; "
        "assert not heavy, f'Unexpected heavy imports: {heavy}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{proc.stderr}\n{proc.stdout}"


# --- 6. Regression tests: evaluated outcome with missing or invalid raw_score ---


@pytest.mark.parametrize(
    "bad_score",
    [None, True, False, "0.5", float("nan"), float("inf"), float("-inf"), -0.1, 1.1, 10**1000, -(10**1000)],
)
def test_url_evaluated_with_missing_or_invalid_score_falls_back(bad_score):
    res = fuse_url_analysis(
        [Finding("url_shortener", 28, "Shortener")],
        enable_ml=True,
        url_outcome=ModelOutcome(status="evaluated", model_version="url-v1.0.0", raw_score=bad_score),
        url_model_available=True,
    )
    _assert_invariants(res)
    assert res.ml_signal.url_model.status == "inference_error"
    assert res.ml_signal.url_model.raw_score is None
    assert res.ml_signal.url_model.band is None
    assert res.ml_signal.status == "inference_error"
    assert res.analysis_mode == "heuristic_only"
    assert res.model_version is None
    assert res.heuristic_score == 28
    assert res.ml_signal.ml_applied_delta == 0
    assert res.score == 28


@pytest.mark.parametrize("bad_score", [None, 10**1000, -(10**1000), float("nan"), True])
def test_message_evaluated_with_invalid_score_falls_back_to_heuristic(bad_score):
    res = fuse_message_analysis(
        [Finding("urgency_pressure", 25, "Urgency")],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=bad_score),
        embedded_url_outcome=ModelOutcome(status="skipped_no_urls"),
    )
    _assert_invariants(res)
    assert res.ml_signal.message_model.status == "inference_error"
    assert res.ml_signal.message_model.raw_score is None
    assert res.ml_signal.message_model.band is None
    assert res.ml_signal.status == "inference_error"
    assert res.analysis_mode == "heuristic_only"
    assert res.model_version is None
    assert res.score == 25
    assert res.ml_signal.ml_applied_delta == 0


def test_embedded_url_evaluated_with_none_score_reports_partial():
    res = fuse_message_analysis(
        [Finding("embedded_url_present", 10, "Link present")],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=0.10),
        embedded_url_outcome=ModelOutcome(
            status="evaluated",
            model_version="url-v1.0.0",
            raw_score=None,
            evaluated_url_count=1,
            skipped_url_count=0,
        ),
    )
    _assert_invariants(res)
    assert res.ml_signal.message_model.status == "evaluated"
    assert res.ml_signal.embedded_url_model.status == "inference_error"
    assert res.ml_signal.embedded_url_model.max_raw_score is None
    assert res.ml_signal.embedded_url_model.band is None
    assert res.ml_signal.embedded_url_warning is None
    assert res.ml_signal.status == "partial"
    assert res.analysis_mode == "hybrid_partial_ml"
    assert res.model_version == "msg-v1.0.0"
    assert res.score == 10
    assert res.ml_signal.ml_applied_delta == 0


def test_both_message_and_embedded_url_evaluated_with_none_score_fall_back():
    res = fuse_message_analysis(
        [Finding("otp_mention", 30, "OTP mention")],
        enable_ml=True,
        message_outcome=ModelOutcome(status="evaluated", model_version="msg-v1.0.0", raw_score=None),
        embedded_url_outcome=ModelOutcome(
            status="evaluated",
            model_version="url-v1.0.0",
            raw_score=None,
            evaluated_url_count=1,
            skipped_url_count=0,
        ),
    )
    _assert_invariants(res)
    assert res.ml_signal.message_model.status == "inference_error"
    assert res.ml_signal.embedded_url_model.status == "inference_error"
    assert res.ml_signal.status == "inference_error"
    assert res.analysis_mode == "heuristic_only"
    assert res.model_version is None
    assert res.score == 30
    assert res.ml_signal.ml_applied_delta == 0
