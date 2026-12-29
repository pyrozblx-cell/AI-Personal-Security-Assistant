"""Fail-closed Module 21 controlled dataset intake, redaction & provenance pipeline.

Reuses Module 19.3 validators (ISO 3166-1 alpha-2, compatible licenses, normalized
SHA-256 hashing) without modifying runtime models or auto-promoting datasets.
Zero raw SMS content is stored or emitted in any report returned by this module.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from app.ml.module19_dataset_audit import (
    COMPATIBLE_LICENSES,
    compute_normalized_message_hash,
    compute_sha256_bytes,
    is_verified_single_region,
    sanitize_text_for_report,
)

IntakeCategory = Literal[
    "TRAINING_CANDIDATE",
    "EVALUATION_ONLY",
    "SYNTHETIC_ONLY",
    "QUARANTINED",
    "REJECTED",
]

ALLOWED_LABELS = frozenset({"ham_transactional", "ham", "scam", "phishing", "spam", "promo"})
TRAINING_ELIGIBLE_LABELS = frozenset({"ham_transactional"})
RESERVED_EVAL_DATASETS = frozenset({"zenodo_25485809", "realistic_eval_v1"})

_OTP_RE = re.compile(r"(?i)\b((?:otp|code|pin|passcode)\D{0,16})\d{4,8}\b")
_ACCT_RE = re.compile(r"(?i)\b((?:a/c|acct|account)\D{0,12})\d{4,}\b")


@dataclass(frozen=True)
class IntakeMetadata:
    """Required provenance metadata for controlled dataset intake."""

    dataset_id: str
    source_url: str
    license: str | None
    synthetic_status: str | None
    collection_methodology: str | None
    region: str | None
    language: str | None
    expected_sha256: str | None = None
    redistribution_allowed: bool = False
    commercial_use_allowed: bool = False
    evaluation_only: bool = False


@dataclass(frozen=True)
class IntakeReport:
    """Privacy-safe intake report (counts and hashes only; zero raw SMS content)."""

    dataset_id: str
    category: IntakeCategory
    requires_manual_approval: bool
    file_sha256: str | None
    total_lines: int
    valid_records: int
    eligible_unique_transactional: int
    exact_duplicates: int
    normalized_duplicates: int
    eval_overlap_count: int
    empty_messages: int
    malformed_lines: int
    invalid_labels: int
    missing_labels: int
    encoding_errors: int
    label_counts: dict[str, int] = field(default_factory=dict)
    normalized_hashes: frozenset[str] = field(default_factory=frozenset)
    reasons: tuple[str, ...] = ()


def redact_sensitive_fields(text: str) -> str:
    """Redact OTPs, account numbers, emails, and phone numbers from text snippets."""
    redacted = _OTP_RE.sub(r"\1[OTP_REDACTED]", text)
    redacted = _ACCT_RE.sub(r"\1[ACCOUNT_REDACTED]", redacted)
    return sanitize_text_for_report(redacted)


def _check_provenance(meta: IntakeMetadata) -> tuple[list[str], IntakeCategory | None]:
    reasons: list[str] = []
    if not meta.source_url.startswith("https://"):
        reasons.append("insecure_or_missing_source_url")
    if not meta.license or meta.license not in COMPATIBLE_LICENSES:
        reasons.append(f"missing_or_incompatible_license:{meta.license}")
    if meta.redistribution_allowed is not True:
        reasons.append("redistribution_not_permitted")
    if meta.commercial_use_allowed is not True:
        reasons.append("commercial_use_not_permitted")
    if not isinstance(meta.collection_methodology, str) or not meta.collection_methodology.strip():
        reasons.append("missing_collection_methodology")
    if not is_verified_single_region(meta.region):
        reasons.append(f"invalid_or_unverified_region:{meta.region}")

    if meta.evaluation_only or meta.dataset_id in RESERVED_EVAL_DATASETS:
        return reasons, "EVALUATION_ONLY"
    if meta.synthetic_status in {"synthetic", "llm_generated", "synthetic_only"}:
        reasons.append(f"synthetic_data:{meta.synthetic_status}")
        return reasons, "SYNTHETIC_ONLY"
    if meta.synthetic_status != "human_collected":
        reasons.append(f"unverified_human_provenance:{meta.synthetic_status}")
        return reasons, "QUARANTINED"
    if reasons:
        return reasons, "REJECTED" if any(r.startswith("missing_or_incompatible_license") for r in reasons) else "QUARANTINED"
    return [], None


def run_dataset_intake(
    jsonl_path: Path,
    meta: IntakeMetadata,
    reserved_eval_hashes: frozenset[str] = frozenset(),
) -> IntakeReport:
    """Validate a JSONL SMS file fail-closed without storing or logging raw message text."""
    reasons, forced_category = _check_provenance(meta)

    file_sha256: str | None = None
    encoding_errors = 0
    raw_bytes = jsonl_path.read_bytes()
    file_sha256 = compute_sha256_bytes(raw_bytes)
    if meta.expected_sha256 and file_sha256 != meta.expected_sha256.lower():
        reasons.append("sha256_mismatch")
        forced_category = "REJECTED"

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        encoding_errors = 1
        reasons.append("invalid_utf8_encoding")
        return IntakeReport(
            dataset_id=meta.dataset_id,
            category="QUARANTINED",
            requires_manual_approval=True,
            file_sha256=file_sha256,
            total_lines=0,
            valid_records=0,
            eligible_unique_transactional=0,
            exact_duplicates=0,
            normalized_duplicates=0,
            eval_overlap_count=0,
            empty_messages=0,
            malformed_lines=0,
            invalid_labels=0,
            missing_labels=0,
            encoding_errors=encoding_errors,
            reasons=tuple(reasons),
        )

    lines = content.splitlines()
    seen_exact: set[str] = set()
    seen_norm: set[str] = set()
    eligible_hashes: set[str] = set()
    label_counts: dict[str, int] = {}

    valid_records = 0
    exact_duplicates = 0
    normalized_duplicates = 0
    eval_overlap_count = 0
    empty_messages = 0
    malformed_lines = 0
    invalid_labels = 0
    missing_labels = 0

    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            malformed_lines += 1
            continue
        if not isinstance(obj, dict):
            malformed_lines += 1
            continue

        msg = obj.get("message")
        if not isinstance(msg, str) or not msg.strip():
            empty_messages += 1
            continue

        label = obj.get("label")
        if not isinstance(label, str) or not label.strip():
            missing_labels += 1
            continue
        label = label.strip().lower()
        if label not in ALLOWED_LABELS:
            invalid_labels += 1
            continue

        valid_records += 1
        label_counts[label] = label_counts.get(label, 0) + 1

        exact_key = msg.strip()
        if exact_key in seen_exact:
            exact_duplicates += 1
            continue
        seen_exact.add(exact_key)

        norm_hash = compute_normalized_message_hash(exact_key)
        if norm_hash in seen_norm:
            normalized_duplicates += 1
            continue
        seen_norm.add(norm_hash)

        if norm_hash in reserved_eval_hashes:
            eval_overlap_count += 1
            continue

        if label in TRAINING_ELIGIBLE_LABELS:
            eligible_hashes.add(norm_hash)

    if eval_overlap_count > 0:
        reasons.append(f"reserved_eval_overlap:{eval_overlap_count}")
        if forced_category is None:
            forced_category = "QUARANTINED"

    if forced_category is not None:
        category: IntakeCategory = forced_category
    elif not eligible_hashes:
        reasons.append("no_eligible_transactional_records")
        category = "QUARANTINED"
    else:
        category = "TRAINING_CANDIDATE"

    return IntakeReport(
        dataset_id=meta.dataset_id,
        category=category,
        requires_manual_approval=True,
        file_sha256=file_sha256,
        total_lines=len(lines),
        valid_records=valid_records,
        eligible_unique_transactional=len(eligible_hashes) if category == "TRAINING_CANDIDATE" else 0,
        exact_duplicates=exact_duplicates,
        normalized_duplicates=normalized_duplicates,
        eval_overlap_count=eval_overlap_count,
        empty_messages=empty_messages,
        malformed_lines=malformed_lines,
        invalid_labels=invalid_labels,
        missing_labels=missing_labels,
        encoding_errors=encoding_errors,
        label_counts=dict(sorted(label_counts.items())),
        normalized_hashes=frozenset(eligible_hashes),
        reasons=tuple(reasons),
    )


def evaluate_intake_readiness(
    reports: list[IntakeReport],
    regions_by_dataset: dict[str, str],
    *,
    min_total: int = 3000,
    min_regions: int = 3,
    min_per_region: int = 500,
) -> dict[str, Any]:
    """Check immutable Module 19/20/21 readiness gates across intake reports."""
    rows_by_region: dict[str, int] = {}
    seen_hashes: set[str] = set()
    unverified_present = False

    for rep in reports:
        if rep.category == "QUARANTINED" and any("unverified_human_provenance" in r for r in rep.reasons):
            unverified_present = True
        if rep.category != "TRAINING_CANDIDATE":
            continue
        region = regions_by_dataset.get(rep.dataset_id)
        if not is_verified_single_region(region):
            continue
        new_hashes = rep.normalized_hashes - seen_hashes
        seen_hashes.update(new_hashes)
        rows_by_region[str(region)] = rows_by_region.get(str(region), 0) + len(new_hashes)

    total = sum(rows_by_region.values())
    qualifying = sorted(r for r, c in rows_by_region.items() if c >= min_per_region)

    if total >= min_total and len(qualifying) >= min_regions:
        decision = "DATA_READY_FOR_INDEPENDENT_REVIEW"
    elif total == 0 and unverified_present:
        decision = "DATA_PROVENANCE_UNVERIFIED"
    else:
        decision = "DATA_INSUFFICIENT"

    return {
        "decision": decision,
        "eligible_unique_rows": total,
        "rows_by_region": dict(sorted(rows_by_region.items())),
        "qualifying_regions": qualifying,
        "requires_manual_approval": True,
    }
