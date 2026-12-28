"""Module 19 automated tests for dataset provenance, licensing, leakage & readiness."""

from pathlib import Path

from app.core.config import Settings
from app.ml.module19_dataset_audit import (
    compute_dataset_leakage,
    compute_sha256_bytes,
    evaluate_readiness,
    load_registry,
    normalize_sms_text,
    sanitize_text_for_report,
    validate_registry,
)
from app.ml.registry import MESSAGE_MODEL_SPEC

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "datasets" / "provenance" / "module19_registry.json"


def test_module19_registry_schema_hashes_and_statuses_are_valid():
    registry = load_registry(REGISTRY_PATH)
    assert registry["registry_version"] == "module19-v1.0.0"
    assert validate_registry(registry) == []


def test_validate_registry_rejects_bad_status_url_hash_and_duplicates():
    bad = {
        "datasets": [
            {
                "id": "dup",
                "name": "Bad",
                "publisher": "Test",
                "source_url": "http://insecure.example",
                "region": "XX",
                "language": "en",
                "collection_period": "2026",
                "synthetic_status": "human_collected",
                "license": "MIT",
                "commercial_use_allowed": True,
                "redistribution_allowed": True,
                "sha256": "not-a-hash",
                "access_status": "acquired",
                "status": "INVENTED_STATUS",
                "role": "test",
                "transactional_ham_rows": -1,
                "notes": "",
            },
            {
                "id": "dup",
                "name": "Bad2",
                "publisher": "Test",
                "source_url": "https://example.org",
                "region": "XX",
                "language": "en",
                "collection_period": "2026",
                "synthetic_status": "human_collected",
                "license": "MIT",
                "commercial_use_allowed": True,
                "redistribution_allowed": True,
                "sha256": None,
                "access_status": "acquired",
                "status": "REJECTED",
                "role": "test",
                "transactional_ham_rows": 0,
                "notes": "",
            },
        ]
    }
    errors = validate_registry(bad)
    assert any("Duplicate dataset id" in e for e in errors)
    assert any("invalid status" in e for e in errors)
    assert any("https://" in e for e in errors)
    assert any("malformed SHA-256" in e for e in errors)
    assert any("non-negative int" in e for e in errors)


def test_readiness_decision_is_data_insufficient_without_consuming_eval_set():
    registry = load_registry(REGISTRY_PATH)
    result = evaluate_readiness(registry)
    assert result["decision"] == "DATA_INSUFFICIENT"
    assert result["usable_accepted_transactional_rows"] == 0
    assert result["missing_rows"] == 3000
    assert result["missing_regions"] == 3


def test_leakage_normalization_sha256_and_privacy_sanitization():
    assert len(compute_sha256_bytes(b"module19")) == 64
    assert normalize_sms_text("Order 12345  shipped") == normalize_sms_text("Order 999 shipped")

    leak = compute_dataset_leakage(
        [{"text": "Code 111 sent", "source": "src_a"}],
        [{"text": "Code 222 sent", "source": "src_a"}],
    )
    assert leak["exact_overlap"] == 0
    assert leak["normalized_overlap"] == 1
    assert leak["source_overlap"] == 1

    redacted = sanitize_text_for_report("Contact test@example.org or +1 555-234-5678")
    assert "test@example.org" not in redacted
    assert "555-234-5678" not in redacted
    assert "[EMAIL_REDACTED]" in redacted
    assert "[PHONE_REDACTED]" in redacted


def test_runtime_defaults_and_model_spec_remain_unchanged():
    settings = Settings()
    assert settings.enable_ml is False
    assert settings.enable_threat_intel is False
    assert settings.enable_auth is False
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})
