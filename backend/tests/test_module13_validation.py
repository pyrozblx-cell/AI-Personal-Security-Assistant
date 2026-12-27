"""Unit tests for Module 13 independent validation helpers, PII-safe audits, and promotion gates."""

import subprocess
import sys

import pytest

from app.ml.download_m13_datasets import ZENODO_EXPECTED_SHA256, _download_https
from app.ml.module13_independent_eval import (
    audit_hf_sample10k_rows,
    classify_zenodo_source,
    evaluate_promotion_gates,
    is_ascii_only,
    wilson_ci_pure,
)
from app.ml.registry import MESSAGE_MODEL_SPEC


def test_classify_zenodo_source_separates_overlapping_and_independent_origins():
    assert classify_zenodo_source("amo") == "amo"
    assert classify_zenodo_source("MIS") == "mis"
    assert classify_zenodo_source("exais") == "exais"
    assert classify_zenodo_source("audr") == "audr"
    assert classify_zenodo_source("627001e1438a83d5e42455f8") == "sms_gateway"
    assert classify_zenodo_source("unexpected_id") == "unknown"


def test_is_ascii_only_detects_non_ascii_scripts_and_quotes():
    assert is_ascii_only("Your order #123 shipped.")
    assert not is_ascii_only("EUR 0.99 \u201cNERIBOK\u201d fee")
    assert not is_ascii_only("DEBlT \u0430lert")


def test_hf_forensic_audit_counts_provenance_and_redacts_pii():
    rows = [
        {
            "is_phishing_original": "false",
            "classification_status": "synthetic",
            "sms_text": "Your HDFC OTP is 123456 for INR 500.",
            "sender": "+919876543210",
            "predicted_is_otp": "true",
            "predicted_otp_intent": "BANK_OR_CARD_TXN_OTP",
        },
        {
            "is_phishing_original": "false",
            "classification_status": "auto_not_otp",
            "sms_text": "ok yup",
            "sender": "",
            "predicted_is_otp": "false",
            "predicted_otp_intent": "",
        },
        {
            "is_phishing_original": "false",
            "classification_status": "success",
            "sms_text": "Receipt sent to alice.example@domain.org for order 99.",
            "sender": "TX-SHOPIN",
            "predicted_is_otp": "false",
            "predicted_otp_intent": "",
        },
        {
            "is_phishing_original": "true",
            "classification_status": "success",
            "sms_text": "Appointment confirmed",
            "sender": "VM-CLINIC",
            "predicted_is_otp": "false",
            "predicted_otp_intent": "",
        },
    ]
    audit = audit_hf_sample10k_rows(rows)
    assert audit["total_rows"] == 4
    assert audit["benign_total"] == 3
    assert audit["classification_status_benign"] == {
        "synthetic": 1,
        "auto_not_otp": 1,
        "success": 1,
    }
    assert audit["short_no_sender_le40_count"] == 1
    assert audit["india_term_benign_count"] == 1
    assert audit["pii_email_count_in_benign"] == 1
    assert audit["dlt_header_benign_count"] == 1
    assert audit["predicted_otp_intent_top"] == {"BANK_OR_CARD_TXN_OTP": 1}

    serialized = repr(audit)
    assert "alice.example@domain.org" not in serialized
    assert "9876543210" not in serialized
    assert "<REDACTED_PHONE>" in serialized


def test_wilson_ci_pure_bounds():
    assert wilson_ci_pure(0, 0) == [0.0, 0.0]
    lo, hi = wilson_ci_pure(19, 20)
    assert 0.75 < lo < 0.96 < hi <= 1.0
    assert wilson_ci_pure(20, 20)[1] == 1.0


def test_promotion_gates_fail_closed_if_any_criterion_fails():
    base = {
        "baseline_txn_fpr": 0.60,
        "candidate_txn_fpr": 0.20,
        "independent_smishing_recall": 0.96,
        "mendeley_smishing_recall": 0.96,
        "realistic_modern_phishing_fnr": 0.125,
        "independent_balanced_brier": 0.08,
        "realistic_brier": 0.11,
        "zero_leakage": True,
    }
    assert all(evaluate_promotion_gates(**base).values())

    overrides = [
        {"independent_smishing_recall": 0.94},
        {"mendeley_smishing_recall": 0.94},
        {"candidate_txn_fpr": 0.35},
        {"realistic_modern_phishing_fnr": 0.30},
        {"independent_balanced_brier": 0.18},
        {"realistic_brier": 0.16},
        {"zero_leakage": False},
    ]
    for patch in overrides:
        checks = evaluate_promotion_gates(**{**base, **patch})
        assert not all(checks.values()), f"Expected failure for {patch}"


def test_downloader_rejects_non_https_and_pins_64_hex_sha256(tmp_path):
    assert len(ZENODO_EXPECTED_SHA256) == 64
    with pytest.raises(ValueError, match="non-HTTPS"):
        _download_https("http://example.com/file.csv", tmp_path / "out.csv")


def test_module13_eval_has_no_heavy_imports_at_top_level():
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import app.ml.module13_independent_eval; "
                "bad = [m for m in ('numpy', 'pandas', 'sklearn', 'skops') if m in sys.modules]; "
                "assert not bad, f'Unexpected heavy imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_runtime_message_model_spec_remains_v1_prior_to_verified_promotion():
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})
