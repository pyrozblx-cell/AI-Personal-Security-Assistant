"""Module 19 / 19.1 automated tests for dataset provenance, licensing, leakage & readiness."""

from copy import deepcopy
from pathlib import Path

import pytest

from app.core.config import Settings
from app.ml.module19_dataset_audit import (
    ISO_3166_1_ALPHA2,
    compute_dataset_leakage,
    compute_normalized_message_hash,
    compute_sha256_bytes,
    deduplicate_cross_dataset_records,
    evaluate_readiness,
    is_verified_single_region,
    load_registry,
    normalize_sms_text,
    sanitize_text_for_report,
    validate_registry,
)
from app.ml.registry import MESSAGE_MODEL_SPEC

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "datasets" / "provenance" / "module19_registry.json"
VALID_SHA = "a" * 64


def _make_valid_entry(ds_id: str, region: str, rows: int = 1000, **overrides) -> dict:
    entry = {
        "id": ds_id,
        "name": f"Dataset {ds_id}",
        "publisher": "Research Org",
        "source_url": f"https://example.org/{ds_id}",
        "region": region,
        "language": "en",
        "collection_period": "2026",
        "synthetic_status": "human_collected",
        "license": "CC BY 4.0",
        "commercial_use_allowed": True,
        "redistribution_allowed": True,
        "sha256": VALID_SHA,
        "access_status": "acquired",
        "status": "ACCEPTED",
        "role": "transactional_ham_training",
        "transactional_ham_rows": rows,
        "overlap_audit": {
            "completed": True,
            "unique_normalized_hashes": rows,
            "method": "sha256_normalized_sms_v1",
        },
        "notes": "Synthetic unit-test fixture only.",
    }
    entry.update(overrides)
    return entry


def _make_registry(datasets: list[dict], **req_overrides) -> dict:
    reqs = {
        "min_legitimate_transactional_rows": 3000,
        "min_distinct_regions": 3,
        "min_rows_per_region": 500,
        "require_commercial_use_allowed": True,
    }
    reqs.update(req_overrides)
    return {"registry_version": "module19-test", "proposed_readiness_requirements": reqs, "datasets": datasets}


def test_module19_registry_schema_hashes_and_statuses_are_valid():
    registry = load_registry(REGISTRY_PATH)
    assert registry["registry_version"] == "module19-v1.0.0"
    assert validate_registry(registry) == []


def test_validate_registry_rejects_bad_status_url_hash_bools_and_duplicates():
    bad = {
        "datasets": [
            _make_valid_entry(
                "dup",
                "US",
                source_url="http://insecure.example",
                sha256="not-a-hash",
                status="INVENTED_STATUS",
                redistribution_allowed="yes",
                commercial_use_allowed="yes",
                transactional_ham_rows=-1,
            ),
            _make_valid_entry("dup", "US", sha256=None, status="REJECTED", transactional_ham_rows=0),
        ]
    }
    errors = validate_registry(bad)
    assert any("Duplicate dataset id" in e for e in errors)
    assert any("invalid status" in e for e in errors)
    assert any("https://" in e for e in errors)
    assert any("malformed SHA-256" in e for e in errors)
    assert any("redistribution_allowed must be a boolean" in e for e in errors)
    assert any("commercial_use_allowed must be a boolean" in e for e in errors)
    assert any("non-negative int" in e for e in errors)


def test_existing_registry_remains_data_insufficient_without_consuming_eval_set():
    registry = load_registry(REGISTRY_PATH)
    result = evaluate_readiness(registry)
    assert result["decision"] == "DATA_INSUFFICIENT"
    assert result["usable_accepted_transactional_rows"] == 0
    assert result["qualifying_regions"] == []
    assert result["missing_rows"] == 3000
    assert result["missing_regions"] == 3
    assert "evaluation_only" in result["excluded_datasets"]["zenodo_25485809"]


def _hash_set(prefix: str, count: int) -> set[str]:
    """Generate ``count`` distinct valid normalized SHA-256 digests without digit folding."""
    return {
        compute_normalized_message_hash(
            f"{prefix} tok_{chr(97 + (i // 676) % 26)}{chr(97 + (i // 26) % 26)}{chr(97 + i % 26)}"
        )
        for i in range(count)
    }


def test_valid_three_region_registry_passes_readiness():
    reg = _make_registry(
        [
            _make_valid_entry("ds_us", "US", rows=1000),
            _make_valid_entry("ds_de", "DE", rows=1000, license="MIT"),
            _make_valid_entry("ds_in", "IN", rows=1000, license="Apache-2.0"),
        ]
    )
    hashes = {
        "ds_us": _hash_set("us", 1000),
        "ds_de": _hash_set("de", 1000),
        "ds_in": _hash_set("in", 1000),
    }
    res = evaluate_readiness(reg, normalized_hashes_by_dataset=hashes)
    assert res["decision"] == "DATA_READY_FOR_EXPERIMENTS"
    assert res["usable_accepted_transactional_rows"] == 3000
    assert res["qualifying_regions"] == ["DE", "IN", "US"]
    assert res["missing_rows"] == 0
    assert res["missing_regions"] == 0
    assert res["excluded_datasets"] == {}


def test_missing_or_mismatched_hash_evidence_fails_closed():
    reg = _make_registry(
        [
            _make_valid_entry("ds_us", "US", rows=1000),
            _make_valid_entry("ds_de", "DE", rows=1000),
            _make_valid_entry("ds_in", "IN", rows=1000),
        ]
    )

    # normalized_hashes_by_dataset=None must NEVER produce a ready status.
    res_none = evaluate_readiness(reg, normalized_hashes_by_dataset=None)
    assert res_none["decision"] == "DATA_INSUFFICIENT"
    assert res_none["usable_accepted_transactional_rows"] == 0
    for ds_id in ("ds_us", "ds_de", "ds_in"):
        assert "missing_normalized_hash_evidence" in res_none["excluded_datasets"][ds_id]

    # Missing dataset ID in hash mapping excludes that dataset.
    res_missing = evaluate_readiness(
        reg,
        normalized_hashes_by_dataset={"ds_us": _hash_set("us", 1000), "ds_de": _hash_set("de", 1000)},
    )
    assert res_missing["decision"] == "DATA_PARTIALLY_READY"
    assert res_missing["usable_accepted_transactional_rows"] == 2000
    assert "missing_normalized_hashes_for_dedup" in res_missing["excluded_datasets"]["ds_in"]

    # Fabricated unique_normalized_hashes metadata (declaring 1000 with only 50 actual hashes) fails closed.
    res_mismatch = evaluate_readiness(
        reg,
        normalized_hashes_by_dataset={
            "ds_us": _hash_set("us", 1000),
            "ds_de": _hash_set("de", 1000),
            "ds_in": _hash_set("in", 50),
        },
    )
    assert res_mismatch["decision"] == "DATA_PARTIALLY_READY"
    assert res_mismatch["usable_accepted_transactional_rows"] == 2000
    assert "hash_count_mismatch" in res_mismatch["excluded_datasets"]["ds_in"]

    # Invalid (non-SHA256) hash string fails closed.
    res_bad_digest = evaluate_readiness(
        reg,
        normalized_hashes_by_dataset={
            "ds_us": _hash_set("us", 1000),
            "ds_de": _hash_set("de", 1000),
            "ds_in": {"not-a-valid-sha256"},
        },
    )
    assert res_bad_digest["decision"] == "DATA_PARTIALLY_READY"
    assert "invalid_normalized_hash_digest" in res_bad_digest["excluded_datasets"]["ds_in"]


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"redistribution_allowed": False}, "redistribution_not_allowed"),
        ({"commercial_use_allowed": False}, "commercial_use_not_allowed"),
        ({"license": "custom_unverified"}, "incompatible_or_unclear_license:custom_unverified"),
        ({"license": "CC BY-NC 4.0"}, "incompatible_or_unclear_license:CC BY-NC 4.0"),
        ({"access_status": "discovered_not_acquired"}, "access_status:discovered_not_acquired"),
        ({"sha256": None}, "missing_or_invalid_sha256"),
        ({"synthetic_status": "llm_generated"}, "synthetic_status:llm_generated"),
        ({"synthetic_status": "mixed_synthetic_and_auto_labeled"}, "synthetic_status:mixed_synthetic_and_auto_labeled"),
        ({"status": "CONDITIONALLY_ACCEPTED"}, "status:CONDITIONALLY_ACCEPTED"),
        ({"role": "untouched_independent_evaluation_only"}, "evaluation_only"),
        ({"region": "NG_EU_multi"}, "unverified_or_mixed_region:NG_EU_multi"),
        ({"region": "mixed_derived"}, "unverified_or_mixed_region:mixed_derived"),
        ({"region": "unknown"}, "unverified_or_mixed_region:unknown"),
        ({"region": "XX"}, "unverified_or_mixed_region:XX"),
        ({"region": "ZZ"}, "unverified_or_mixed_region:ZZ"),
        ({"transactional_ham_rows": 0}, "no_valid_transactional_ham_rows"),
        ({"overlap_audit": None}, "missing_or_incomplete_overlap_audit"),
        ({"overlap_audit": {"completed": False, "unique_normalized_hashes": 1000, "method": "v1"}}, "missing_or_incomplete_overlap_audit"),
        ({"overlap_audit": {"completed": True, "unique_normalized_hashes": 0, "method": "v1"}}, "invalid_overlap_audit_metadata"),
        ({"overlap_audit": {"completed": True, "unique_normalized_hashes": 1000, "method": "   "}}, "invalid_overlap_audit_metadata"),
    ],
)
def test_readiness_excludes_each_ineligible_dataset_reason(overrides, expected_reason):
    bad_entry = _make_valid_entry("ds_bad", "IN", rows=1000)
    bad_entry.update(overrides)
    reg = _make_registry(
        [
            _make_valid_entry("ds_us", "US", rows=1000),
            _make_valid_entry("ds_de", "DE", rows=1000),
            bad_entry,
        ]
    )
    res = evaluate_readiness(
        reg,
        normalized_hashes_by_dataset={
            "ds_us": _hash_set("us", 1000),
            "ds_de": _hash_set("de", 1000),
            "ds_bad": _hash_set("bad", 1000),
        },
    )
    assert res["decision"] != "DATA_READY_FOR_EXPERIMENTS"
    assert expected_reason in res["excluded_datasets"]["ds_bad"]
    assert res["usable_accepted_transactional_rows"] == 2000


def test_duplicate_region_records_do_not_inflate_qualifying_region_count():
    reg = _make_registry(
        [
            _make_valid_entry("ds_us_1", "US", rows=1000),
            _make_valid_entry("ds_us_2", "US", rows=1000),
            _make_valid_entry("ds_us_3", "US", rows=1000),
        ]
    )
    res = evaluate_readiness(
        reg,
        normalized_hashes_by_dataset={
            "ds_us_1": _hash_set("us_alpha", 1000),
            "ds_us_2": _hash_set("us_beta", 1000),
            "ds_us_3": _hash_set("us_gamma", 1000),
        },
    )
    assert res["decision"] == "DATA_PARTIALLY_READY"
    assert res["usable_accepted_transactional_rows"] == 3000
    assert res["qualifying_regions"] == ["US"]
    assert res["missing_regions"] == 2


def test_missing_metadata_and_invalid_thresholds_fail_safely():
    bad_entry = _make_valid_entry("ds_missing", "US")
    del bad_entry["license"]
    with pytest.raises(ValueError, match="Invalid dataset registry"):
        evaluate_readiness(_make_registry([bad_entry]))

    bad_reg = deepcopy(_make_registry([_make_valid_entry("ds_us", "US")]))
    bad_reg["proposed_readiness_requirements"]["min_legitimate_transactional_rows"] = 100
    with pytest.raises(ValueError, match="min_legitimate_transactional_rows"):
        evaluate_readiness(bad_reg)

    missing_reqs = {"registry_version": "test", "datasets": [_make_valid_entry("ds_us", "US")]}
    with pytest.raises(TypeError, match="proposed_readiness_requirements"):
        evaluate_readiness(missing_reqs)


def test_is_verified_single_region_helper():
    assert len(ISO_3166_1_ALPHA2) == 249
    for valid_code in ("US", "DE", "IN", "NG", "GB", "JP", "AX"):
        assert is_verified_single_region(valid_code) is True
    for invalid_code in ("XX", "ZZ", "NG_EU_multi", "SG_CN", "us", "mixed", "undocumented", "", None):
        assert is_verified_single_region(invalid_code) is False


def test_cross_dataset_identical_and_partial_overlap_cannot_inflate_threshold():
    # Use distinct alphabetic tokens so <num> folding keeps 1,000 unique templates.
    def _token(i: int) -> str:
        return f"tok_{chr(97 + (i // 676) % 26)}{chr(97 + (i // 26) % 26)}{chr(97 + i % 26)}"

    # Two datasets with identical normalized messages must NOT satisfy 3,000 rows.
    shared_hashes = {compute_normalized_message_hash(f"Order {_token(i)} shipped") for i in range(1000)}
    us_hashes = {compute_normalized_message_hash(f"US alert {_token(i)}") for i in range(1000)}

    reg_identical = _make_registry(
        [
            _make_valid_entry("ds_us", "US", rows=1000),
            _make_valid_entry("ds_de", "DE", rows=1000),
            _make_valid_entry("ds_in", "IN", rows=1000),
        ]
    )
    res_ident = evaluate_readiness(
        reg_identical,
        normalized_hashes_by_dataset={"ds_us": us_hashes, "ds_de": shared_hashes, "ds_in": set(shared_hashes)},
    )
    assert res_ident["decision"] == "DATA_PARTIALLY_READY"
    assert res_ident["usable_accepted_transactional_rows"] == 2000
    assert res_ident["cross_dataset_duplicates_removed"] == 1000
    assert res_ident["missing_rows"] == 1000

    # Partially overlapping dataset (400 overlaps) still falls short of 3,000 rows.
    in_partial = set(sorted(shared_hashes)[:400]) | {
        compute_normalized_message_hash(f"IN unique {_token(i)}") for i in range(600)
    }
    res_partial = evaluate_readiness(
        reg_identical,
        normalized_hashes_by_dataset={"ds_us": us_hashes, "ds_de": shared_hashes, "ds_in": in_partial},
    )
    assert res_partial["decision"] == "DATA_PARTIALLY_READY"
    assert res_partial["usable_accepted_transactional_rows"] == 2600
    assert res_partial["cross_dataset_duplicates_removed"] == 400
    assert res_partial["missing_rows"] == 400

    # Independent datasets with zero overlap pass DATA_READY_FOR_EXPERIMENTS.
    in_unique = {compute_normalized_message_hash(f"IN distinct {_token(i)}") for i in range(1000)}
    res_ind = evaluate_readiness(
        reg_identical,
        normalized_hashes_by_dataset={"ds_us": us_hashes, "ds_de": shared_hashes, "ds_in": in_unique},
    )
    assert res_ind["decision"] == "DATA_READY_FOR_EXPERIMENTS"
    assert res_ind["usable_accepted_transactional_rows"] == 3000
    assert res_ind["cross_dataset_duplicates_removed"] == 0


def test_deduplicate_cross_dataset_records_uses_normalized_hashes():
    dedup = deduplicate_cross_dataset_records(
        {
            "ds_a": [{"text": "Code 111 sent"}, {"text": "Parcel 10 shipped"}],
            "ds_b": [{"text": "code 999  sent"}, {"text": "Appointment confirmed"}],
        }
    )
    assert dedup["total_input_records"] == 4
    assert dedup["total_unique_normalized_hashes"] == 3
    assert dedup["cross_dataset_overlap_removed"] == 1
    assert dedup["per_dataset_unique_after_dedup"] == {"ds_a": 2, "ds_b": 1}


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
