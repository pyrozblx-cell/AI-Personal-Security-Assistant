"""Module 21 controlled dataset intake, redaction, and provenance tests (synthetic only)."""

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


def test_valid_licensed_dataset_is_candidate_requiring_manual_approval(tmp_path):
    p = tmp_path / "valid.jsonl"
    sha = _write_jsonl(
        p,
        [
            {"message": "Your parcel alpha has shipped.", "label": "ham_transactional"},
            {"message": "Your monthly statement beta is ready.", "label": "ham_transactional"},
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_valid", sha))
    assert rep.category == "TRAINING_CANDIDATE"
    assert rep.requires_manual_approval is True
    assert rep.eligible_unique_transactional == 2
    assert rep.file_sha256 == sha


def test_missing_license_rejected(tmp_path):
    p = tmp_path / "nol.jsonl"
    _write_jsonl(p, [{"message": "Parcel shipped.", "label": "ham_transactional"}])
    rep = run_dataset_intake(p, _valid_meta("ds_nol", license=None))
    assert rep.category == "REJECTED"
    assert any("missing_or_incompatible_license" in r for r in rep.reasons)


def test_unknown_human_status_quarantined_and_synthetic_marked(tmp_path):
    p = tmp_path / "src.jsonl"
    _write_jsonl(p, [{"message": "Parcel shipped.", "label": "ham_transactional"}])

    unk = run_dataset_intake(p, _valid_meta("ds_unk", synthetic_status="unknown"))
    assert unk.category == "QUARANTINED"
    assert any("unverified_human_provenance" in r for r in unk.reasons)

    syn = run_dataset_intake(p, _valid_meta("ds_syn", synthetic_status="llm_generated"))
    assert syn.category == "SYNTHETIC_ONLY"
    assert syn.eligible_unique_transactional == 0


def test_region_and_methodology_failures_quarantine(tmp_path):
    p = tmp_path / "reg.jsonl"
    _write_jsonl(p, [{"message": "Parcel shipped.", "label": "ham_transactional"}])

    assert run_dataset_intake(p, _valid_meta("ds_r1", region="unknown")).category == "QUARANTINED"
    assert run_dataset_intake(p, _valid_meta("ds_r2", region="ZZ")).category == "QUARANTINED"
    assert run_dataset_intake(p, _valid_meta("ds_r3", collection_methodology="  ")).category == "QUARANTINED"


def test_message_validation_duplicates_malformed_labels_and_empty(tmp_path):
    p = tmp_path / "mix.jsonl"
    _write_jsonl(
        p,
        [
            {"message": "Order 101 dispatched.", "label": "ham_transactional"},
            {"message": "Order 101 dispatched.", "label": "ham_transactional"},  # exact dup
            {"message": "order 999  dispatched.", "label": "ham_transactional"},  # normalized dup
            {"message": "Missing label row"},
            {"message": "Bad label row", "label": "totally_invalid"},
            {"message": "   ", "label": "ham_transactional"},
            "{not valid json",
        ],
    )
    rep = run_dataset_intake(p, _valid_meta("ds_mix"))
    assert rep.exact_duplicates == 1
    assert rep.normalized_duplicates == 1
    assert rep.missing_labels == 1
    assert rep.invalid_labels == 1
    assert rep.empty_messages == 1
    assert rep.malformed_lines == 1
    assert rep.eligible_unique_transactional == 1


def test_invalid_utf8_encoding_quarantined(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_bytes(b"\xff\xfe\x00\x01invalid")
    rep = run_dataset_intake(p, _valid_meta("ds_enc"))
    assert rep.category == "QUARANTINED"
    assert rep.encoding_errors == 1


def test_sha256_mismatch_rejected(tmp_path):
    p = tmp_path / "sha.jsonl"
    _write_jsonl(p, [{"message": "Parcel shipped.", "label": "ham_transactional"}])
    rep = run_dataset_intake(p, _valid_meta("ds_sha", expected_sha256="0" * 64))
    assert rep.category == "REJECTED"
    assert "sha256_mismatch" in rep.reasons


def test_eval_overlap_quarantines_and_eval_only_stays_isolated(tmp_path):
    p = tmp_path / "ov.jsonl"
    _write_jsonl(p, [{"message": "Eval overlap alert alpha.", "label": "ham_transactional"}])
    eval_h = frozenset({compute_normalized_message_hash("Eval overlap alert alpha.")})
    rep = run_dataset_intake(p, _valid_meta("ds_ov"), reserved_eval_hashes=eval_h)
    assert rep.category == "QUARANTINED"
    assert rep.eval_overlap_count == 1
    assert rep.eligible_unique_transactional == 0

    eval_rep = run_dataset_intake(p, _valid_meta("zenodo_25485809", evaluation_only=True))
    assert eval_rep.category == "EVALUATION_ONLY"
    assert eval_rep.eligible_unique_transactional == 0


def test_privacy_redaction_strips_phone_otp_account_and_email():
    sample = "OTP is 482913 for A/c 1234567890. Call +1 555-867-5309 or mail user@example.org."
    out = redact_sensitive_fields(sample)
    for secret in ("482913", "1234567890", "555-867-5309", "user@example.org"):
        assert secret not in out
    assert "[OTP_REDACTED]" in out
    assert "[ACCOUNT_REDACTED]" in out
    assert "[PHONE_REDACTED]" in out
    assert "[EMAIL_REDACTED]" in out


def test_readiness_insufficient_unverified_and_registry_integrity(tmp_path):
    assert validate_registry(load_registry(REGISTRY_PATH)) == []

    p = tmp_path / "small.jsonl"
    _write_jsonl(p, [{"message": "Parcel alpha shipped.", "label": "ham_transactional"}])
    unk = run_dataset_intake(p, _valid_meta("ds_u", synthetic_status="unknown"))
    assert evaluate_intake_readiness([unk], {"ds_u": "US"})["decision"] == "DATA_PROVENANCE_UNVERIFIED"

    small = run_dataset_intake(p, _valid_meta("ds_s"))
    res = evaluate_intake_readiness([small], {"ds_s": "US"})
    assert res["decision"] == "DATA_INSUFFICIENT"
    assert res["requires_manual_approval"] is True


def test_intake_performance_on_synthetic_fixture_and_runtime_invariants(tmp_path):
    rows = [{"message": f"Synthetic parcel token_{chr(97 + (i // 676) % 26)}{chr(97 + (i // 26) % 26)}{chr(97 + i % 26)} ready.", "label": "ham_transactional"} for i in range(600)]
    p = tmp_path / "perf.jsonl"
    _write_jsonl(p, rows)
    t0 = time.perf_counter()
    rep = run_dataset_intake(p, _valid_meta("ds_perf"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert rep.eligible_unique_transactional == 600
    assert elapsed_ms < 2_000.0

    s = Settings()
    assert s.enable_ml is False and s.enable_threat_intel is False and s.enable_auth is False
    assert MESSAGE_MODEL_SPEC.supported_versions == frozenset({"msg-v1.0.0"})
