"""Module 21/22 controlled dataset intake, redaction, and provenance tests (25 distinct tests)."""

import json
import time
from pathlib import Path

from app.core.config import Settings
from app.ml.module19_dataset_audit import (
    compute_normalized_message_hash,
    compute_sha256_bytes,
    load_registry,
    validate_registry,
)
from app.ml.module21_intake import (
    IntakeMetadata,
    evaluate_intake_readiness,
    redact_sensitive_fields,
    run_dataset_intake,
)
from app.ml.registry import MESSAGE_MODEL_SPEC

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "datasets" / "provenance" / "module19_registry.json"


def _write_jsonl(path: Path, rows: list[dict | str]) -> str:
    payload = "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows).encode("utf-8")
    path.write_bytes(payload)
    return compute_sha256_bytes(payload)


def _valid_meta(ds_id: str, sha: str | None = None, **overrides) -> IntakeMetadata:
    base = {
        "dataset_id": ds_id,
        "source_url": f"https://example.org/{ds_id}",
        "license": "CC BY 4.0",
        "synthetic_status": "human_collected",
        "collection_methodology": "Opt-in anonymized research collection.",
        "region": "US",
        "language": "en",
        "expected_sha256": sha,
        "redistribution_allowed": True,
        "commercial_use_allowed": True,
        "evaluation_only": False,
    }
    base.update(overrides)
    return IntakeMetadata(**base)


def _alpha_rows(prefix: str, count: int) -> list[dict]:
    return [
        {
            "message": f"{prefix} parcel tok_{chr(97 + (i // 676) % 26)}{chr(97 + (i // 26) % 26)}{chr(97 + i % 26)} ready.",
            "label": "ham_transactional",
        }
        for i in range(count)
    ]


# 1. Valid licensed dataset
def test_01_valid_licensed_dataset_becomes_training_candidate(tmp_path):
    p = tmp_path / "valid.jsonl"
    sha = _write_jsonl(p, _alpha_rows("us", 2))
    rep = run_dataset_intake(p, _valid_meta("ds_valid", sha))
    assert rep.category == "TRAINING_CANDIDATE"
    assert rep.eligible_unique_transactional == 2
    assert rep.file_sha256 == sha


# 2. Missing license
def test_02_missing_license_rejected(tmp_path):
    p = tmp_path / "nol.jsonl"
    _write_jsonl(p, _alpha_rows("nl", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_nol", license=None))
    assert rep.category == "REJECTED"
    assert any("missing_or_incompatible_license" in r for r in rep.reasons)


# 3. Unknown human/synthetic status
def test_03_unknown_human_synthetic_status_quarantined(tmp_path):
    p = tmp_path / "unk.jsonl"
    _write_jsonl(p, _alpha_rows("uk", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_unk", synthetic_status="unknown"))
    assert rep.category == "QUARANTINED"
    assert any("unverified_human_provenance" in r for r in rep.reasons)


# 4. Explicit synthetic data
def test_04_explicit_synthetic_data_marked_synthetic_only(tmp_path):
    p = tmp_path / "syn.jsonl"
    _write_jsonl(p, _alpha_rows("sy", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_syn", synthetic_status="llm_generated"))
    assert rep.category == "SYNTHETIC_ONLY"
    assert rep.eligible_unique_transactional == 0


# 5. Unknown region
def test_05_unknown_region_quarantined(tmp_path):
    p = tmp_path / "ru.jsonl"
    _write_jsonl(p, _alpha_rows("ru", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_ru", region="unknown"))
    assert rep.category == "QUARANTINED"
    assert any("invalid_or_unverified_region" in r for r in rep.reasons)


# 6. Invalid region code
def test_06_invalid_iso_region_code_quarantined(tmp_path):
    p = tmp_path / "zz.jsonl"
    _write_jsonl(p, _alpha_rows("zz", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_zz", region="ZZ"))
    assert rep.category == "QUARANTINED"
    assert any("invalid_or_unverified_region" in r for r in rep.reasons)


# 7. Missing collection methodology
def test_07_missing_collection_methodology_quarantined(tmp_path):
    p = tmp_path / "cm.jsonl"
    _write_jsonl(p, _alpha_rows("cm", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_cm", collection_methodology="   "))
    assert rep.category == "QUARANTINED"
    assert "missing_collection_methodology" in rep.reasons


# 8. Exact duplicate messages
def test_08_exact_duplicate_messages_deduplicated(tmp_path):
    p = tmp_path / "dup.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_dup"))
    assert rep.exact_duplicates == 1
    assert rep.eligible_unique_transactional == 1


# 9. Normalized duplicate messages
def test_09_normalized_duplicate_messages_deduplicated(tmp_path):
    p = tmp_path / "ndup.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order 101 dispatched.", "label": "ham_transactional"},
            {"message": "order 999  dispatched.", "label": "ham_transactional"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_ndup"))
    assert rep.normalized_duplicates == 1
    assert rep.eligible_unique_transactional == 1


# 10. Missing labels
def test_10_missing_labels_counted_and_excluded(tmp_path):
    p = tmp_path / "ml.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
            {"message": "Missing label row"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_ml"))
    assert rep.missing_labels == 1
    assert rep.eligible_unique_transactional == 1


# 11. Invalid labels
def test_11_invalid_labels_counted_and_excluded(tmp_path):
    p = tmp_path / "il.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
            {"message": "Bad label row", "label": "totally_invalid"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_il"))
    assert rep.invalid_labels == 1
    assert rep.eligible_unique_transactional == 1


# 12. Malformed JSONL
def test_12_malformed_jsonl_lines_counted_safely(tmp_path):
    p = tmp_path / "badj.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
            "{not valid json",
            "[1, 2, 3]",
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_badj"))
    assert rep.malformed_lines == 2
    assert rep.eligible_unique_transactional == 1


# 13. Invalid encoding
def test_13_invalid_utf8_encoding_quarantined(tmp_path):
    p = tmp_path / "enc.jsonl"
    p.write_bytes(b"\xff\xfe\x00\x01invalid")
    rep = run_dataset_intake(p, _valid_meta("ds_enc"))
    assert rep.category == "QUARANTINED"
    assert rep.encoding_errors == 1


# 14. Empty messages
def test_14_empty_messages_counted_and_excluded(tmp_path):
    p = tmp_path / "emp.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order alpha dispatched.", "label": "ham_transactional"},
            {"message": "   ", "label": "ham_transactional"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_emp"))
    assert rep.empty_messages == 1
    assert rep.eligible_unique_transactional == 1


# 15. Raw phone-number redaction
def test_15_raw_phone_number_redacted():
    out = redact_sensitive_fields("Call +1 555-867-5309 for support.")
    assert "555-867-5309" not in out
    assert "[PHONE_REDACTED]" in out


# 16. OTP and account/email redaction
def test_16_otp_account_and_email_redacted():
    out = redact_sensitive_fields("OTP is 482913 for A/c 1234567890. Mail user@example.org.")
    for secret in ("482913", "1234567890", "user@example.org"):
        assert secret not in out
    assert "[OTP_REDACTED]" in out
    assert "[ACCOUNT_REDACTED]" in out
    assert "[EMAIL_REDACTED]" in out


# 17. Evaluation-set overlap
def test_17_reserved_eval_overlap_quarantines(tmp_path):
    p = tmp_path / "ov.jsonl"
    _write_jsonl(p, [{"message": "Eval overlap alert alpha.", "label": "ham_transactional"}])
    eval_h = frozenset({compute_normalized_message_hash("Eval overlap alert alpha.")})
    rep = run_dataset_intake(p, _valid_meta("ds_ov"), reserved_eval_hashes=eval_h)
    assert rep.category == "QUARANTINED"
    assert rep.eval_overlap_count == 1
    assert rep.eligible_unique_transactional == 0


# 18. Registry integrity
def test_18_existing_registry_integrity_is_valid():
    assert validate_registry(load_registry(REGISTRY_PATH)) == []


# 19. SHA-256 mismatch
def test_19_sha256_mismatch_rejected(tmp_path):
    p = tmp_path / "sha.jsonl"
    _write_jsonl(p, _alpha_rows("sh", 1))
    rep = run_dataset_intake(p, _valid_meta("ds_sha", expected_sha256="0" * 64))
    assert rep.category == "REJECTED"
    assert "sha256_mismatch" in rep.reasons


# 20. Incomplete provenance
def test_20_incomplete_provenance_returns_unverified_decision(tmp_path):
    p = tmp_path / "unv.jsonl"
    _write_jsonl(p, _alpha_rows("uv", 1))
    unk = run_dataset_intake(p, _valid_meta("ds_uv", synthetic_status="unknown"))
    assert evaluate_intake_readiness([unk], {"ds_uv": "US"})["decision"] == "DATA_PROVENANCE_UNVERIFIED"


# 21. Insufficient regional coverage
def test_21_insufficient_regional_coverage_returns_insufficient(tmp_path):
    p1 = tmp_path / "r1.jsonl"
    p2 = tmp_path / "r2.jsonl"
    _write_jsonl(p1, _alpha_rows("usa", 1500))
    _write_jsonl(p2, _alpha_rows("deu", 1500))
    rep1 = run_dataset_intake(p1, _valid_meta("ds_r1", region="US"))
    rep2 = run_dataset_intake(p2, _valid_meta("ds_r2", region="DE"))
    res = evaluate_intake_readiness([rep1, rep2], {"ds_r1": "US", "ds_r2": "DE"})
    assert res["decision"] == "DATA_INSUFFICIENT"
    assert res["qualifying_regions"] == ["DE", "US"]


# 22. Insufficient unique-message count
def test_22_insufficient_unique_message_count_returns_insufficient(tmp_path):
    p = tmp_path / "small.jsonl"
    _write_jsonl(p, _alpha_rows("sm", 10))
    rep = run_dataset_intake(p, _valid_meta("ds_sm"))
    res = evaluate_intake_readiness([rep], {"ds_sm": "US"})
    assert res["decision"] == "DATA_INSUFFICIENT"
    assert res["eligible_unique_rows"] == 10


# 23. Valid candidate still requires manual approval
def test_23_valid_three_region_candidates_still_require_manual_approval(tmp_path):
    reports = []
    regions = {}
    for ds_id, region, prefix in (("d_us", "US", "us_m"), ("d_de", "DE", "de_m"), ("d_in", "IN", "in_m")):
        p = tmp_path / f"{ds_id}.jsonl"
        _write_jsonl(p, _alpha_rows(prefix, 1000))
        reports.append(run_dataset_intake(p, _valid_meta(ds_id, region=region)))
        regions[ds_id] = region
    res = evaluate_intake_readiness(reports, regions)
    assert res["decision"] == "DATA_READY_FOR_INDEPENDENT_REVIEW"
    assert res["requires_manual_approval"] is True
    assert all(r.requires_manual_approval is True for r in reports)


# 24. Redistribution & commercial-use restrictions enforced
def test_24_redistribution_and_commercial_restrictions_quarantine(tmp_path):
    p = tmp_path / "perm.jsonl"
    _write_jsonl(p, _alpha_rows("pm", 1))
    no_redir = run_dataset_intake(p, _valid_meta("ds_nr", redistribution_allowed=False))
    no_comm = run_dataset_intake(p, _valid_meta("ds_nc", commercial_use_allowed=False))
    assert no_redir.category == "QUARANTINED"
    assert "redistribution_not_permitted" in no_redir.reasons
    assert no_comm.category == "QUARANTINED"
    assert "commercial_use_not_permitted" in no_comm.reasons


# 25. Intake latency & runtime invariants
def test_25_intake_performance_and_runtime_invariants(tmp_path):
    p = tmp_path / "perf.jsonl"
    _write_jsonl(p, _alpha_rows("pf", 600))
    t0 = time.perf_counter()
    rep = run_dataset_intake(p, _valid_meta("ds_perf"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert rep.eligible_unique_transactional == 600
    assert elapsed_ms < 2_000.0

    s = Settings()
    assert s.enable_ml is False and s.enable_threat_intel is False and s.enable_auth is False
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})
