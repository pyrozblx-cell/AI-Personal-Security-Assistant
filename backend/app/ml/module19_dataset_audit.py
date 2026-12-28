"""Pure-Python Module 19 dataset registry validation, privacy, leakage & readiness helpers."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

VALID_STATUSES = frozenset(
    {
        "ACCEPTED",
        "CONDITIONALLY_ACCEPTED",
        "REJECTED",
        "ACCESS_UNAVAILABLE",
        "LICENSE_UNCLEAR",
    }
)

COMPATIBLE_LICENSES = frozenset(
    {
        "CC BY 4.0",
        "MIT",
        "Apache-2.0",
        "CC0 1.0",
    }
)

REQUIRED_DATASET_FIELDS = frozenset(
    {
        "id",
        "name",
        "publisher",
        "source_url",
        "region",
        "language",
        "collection_period",
        "synthetic_status",
        "license",
        "commercial_use_allowed",
        "redistribution_allowed",
        "sha256",
        "access_status",
        "status",
        "role",
        "transactional_ham_rows",
        "notes",
    }
)

REQUIRED_READINESS_KEYS = frozenset(
    {
        "min_legitimate_transactional_rows",
        "min_distinct_regions",
        "min_rows_per_region",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Locally maintained ISO 3166-1 alpha-2 officially assigned country codes (249 codes).
# Source: ISO 3166 Maintenance Agency (no runtime network access).
# Maintenance: update only from an official ISO 3166-1 alpha-2 release with a unit test.
ISO_3166_1_ALPHA2: frozenset[str] = frozenset(
    {
        "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT",
        "AU", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI",
        "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY",
        "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
        "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
        "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK",
        "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL",
        "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
        "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR",
        "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
        "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS",
        "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
        "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW",
        "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP",
        "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
        "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
        "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM",
        "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF",
        "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW",
        "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
        "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
    }
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s\-()]{8,}\d)(?!\d)")


def load_registry(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _is_positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_non_negative_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def is_verified_single_region(region: object) -> bool:
    """Return True iff ``region`` is an officially assigned ISO 3166-1 alpha-2 code."""
    if not isinstance(region, str):
        return False
    code = region.strip()
    return code in ISO_3166_1_ALPHA2


def validate_registry(registry: dict[str, Any]) -> list[str]:
    """Validate provenance schema, statuses, URLs, booleans, and SHA-256 formatting."""
    errors: list[str] = []
    if not isinstance(registry, dict):
        return ["Registry must be a JSON object."]
    datasets = registry.get("datasets")
    if not isinstance(datasets, list) or not datasets:
        return ["Registry must contain a non-empty 'datasets' list."]

    seen_ids: set[str] = set()
    for idx, entry in enumerate(datasets):
        if not isinstance(entry, dict):
            errors.append(f"Entry {idx} is not an object.")
            continue
        missing = sorted(REQUIRED_DATASET_FIELDS - set(entry.keys()))
        if missing:
            errors.append(f"Entry {entry.get('id', idx)} missing fields: {missing}")
        ds_id = str(entry.get("id", ""))
        if not ds_id:
            errors.append(f"Entry {idx} has empty id")
        elif ds_id in seen_ids:
            errors.append(f"Duplicate dataset id: {ds_id}")
        seen_ids.add(ds_id)
        if entry.get("status") not in VALID_STATUSES:
            errors.append(f"{ds_id}: invalid status {entry.get('status')!r}")
        url = str(entry.get("source_url", ""))
        if not url.startswith("https://"):
            errors.append(f"{ds_id}: source_url must use https://")
        sha = entry.get("sha256")
        if sha is not None and not _SHA256_RE.match(str(sha)):
            errors.append(f"{ds_id}: malformed SHA-256 digest {sha!r}")
        if not isinstance(entry.get("redistribution_allowed"), bool):
            errors.append(f"{ds_id}: redistribution_allowed must be a boolean")
        if not isinstance(entry.get("commercial_use_allowed"), bool):
            errors.append(f"{ds_id}: commercial_use_allowed must be a boolean")
        if not _is_non_negative_int(entry.get("transactional_ham_rows")):
            errors.append(f"{ds_id}: transactional_ham_rows must be a non-negative int")
    return errors


def _validate_readiness_requirements(reqs: object) -> tuple[int, int, int, bool]:
    """Validate and unpack readiness thresholds strictly."""
    if not isinstance(reqs, dict):
        raise TypeError("proposed_readiness_requirements must be a mapping.")
    missing = sorted(REQUIRED_READINESS_KEYS - set(reqs.keys()))
    if missing:
        raise ValueError(f"proposed_readiness_requirements missing keys: {missing}")

    min_rows = reqs["min_legitimate_transactional_rows"]
    min_regions = reqs["min_distinct_regions"]
    min_per_region = reqs["min_rows_per_region"]
    if not (_is_positive_int(min_rows) and _is_positive_int(min_regions) and _is_positive_int(min_per_region)):
        raise ValueError("Readiness thresholds must be positive integers.")
    if min_rows < min_regions * min_per_region:
        raise ValueError(
            "min_legitimate_transactional_rows must be >= min_distinct_regions * min_rows_per_region."
        )

    require_commercial = reqs.get("require_commercial_use_allowed", True)
    if not isinstance(require_commercial, bool):
        raise TypeError("require_commercial_use_allowed must be a boolean.")

    return min_rows, min_regions, min_per_region, require_commercial


def _dataset_exclusion_reasons(entry: dict[str, Any], require_commercial: bool) -> list[str]:
    """Return every reason a dataset cannot count toward training readiness (empty if eligible)."""
    reasons: list[str] = []

    if entry.get("role") == "untouched_independent_evaluation_only":
        reasons.append("evaluation_only")
    if entry.get("status") != "ACCEPTED":
        reasons.append(f"status:{entry.get('status')}")
    if entry.get("synthetic_status") != "human_collected":
        reasons.append(f"synthetic_status:{entry.get('synthetic_status')}")
    if entry.get("access_status") != "acquired":
        reasons.append(f"access_status:{entry.get('access_status')}")
    sha = entry.get("sha256")
    if not isinstance(sha, str) or not _SHA256_RE.match(sha):
        reasons.append("missing_or_invalid_sha256")
    if entry.get("license") not in COMPATIBLE_LICENSES:
        reasons.append(f"incompatible_or_unclear_license:{entry.get('license')}")
    if entry.get("redistribution_allowed") is not True:
        reasons.append("redistribution_not_allowed")
    if require_commercial and entry.get("commercial_use_allowed") is not True:
        reasons.append("commercial_use_not_allowed")
    if not is_verified_single_region(entry.get("region")):
        reasons.append(f"unverified_or_mixed_region:{entry.get('region')}")
    rows = entry.get("transactional_ham_rows")
    if not _is_non_negative_int(rows) or rows == 0:
        reasons.append("no_valid_transactional_ham_rows")
    audit = entry.get("overlap_audit")
    if not isinstance(audit, dict) or audit.get("completed") is not True:
        reasons.append("missing_or_incomplete_overlap_audit")
    else:
        unique_cnt = audit.get("unique_normalized_hashes")
        method = audit.get("method")
        if not _is_positive_int(unique_cnt) or not isinstance(method, str) or not method.strip():
            reasons.append("invalid_overlap_audit_metadata")

    return reasons


def sanitize_text_for_report(text: str) -> str:
    """Redact emails and phone-like digit sequences from example error snippets."""
    redacted = _EMAIL_RE.sub("[EMAIL_REDACTED]", text)
    return _PHONE_RE.sub("[PHONE_REDACTED]", redacted)


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_sms_text(text: str) -> str:
    lowered = text.strip().lower()
    lowered = re.sub(r"\d+", "<num>", lowered)
    return re.sub(r"\s+", " ", lowered)


def compute_normalized_message_hash(text: str) -> str:
    """Return SHA-256 hex digest of normalized message text (privacy-safe identifier)."""
    return compute_sha256_bytes(normalize_sms_text(text).encode("utf-8"))


def deduplicate_cross_dataset_records(
    datasets_by_id: dict[str, list[dict[str, str]]],
) -> dict[str, Any]:
    """Deduplicate messages across dataset IDs using normalized SHA-256 hashes only."""
    seen_hashes: set[str] = set()
    per_dataset_total: dict[str, int] = {}
    per_dataset_unique: dict[str, int] = {}
    overlap_removed = 0

    for ds_id in sorted(datasets_by_id.keys()):
        records = datasets_by_id[ds_id]
        per_dataset_total[ds_id] = len(records)
        unique_for_ds = 0
        for rec in records:
            digest = compute_normalized_message_hash(rec["text"])
            if digest in seen_hashes:
                overlap_removed += 1
            else:
                seen_hashes.add(digest)
                unique_for_ds += 1
        per_dataset_unique[ds_id] = unique_for_ds

    return {
        "total_input_records": sum(per_dataset_total.values()),
        "total_unique_normalized_hashes": len(seen_hashes),
        "cross_dataset_overlap_removed": overlap_removed,
        "per_dataset_total": per_dataset_total,
        "per_dataset_unique_after_dedup": per_dataset_unique,
    }


def compute_dataset_leakage(
    train_records: list[dict[str, str]],
    eval_records: list[dict[str, str]],
) -> dict[str, int]:
    """Compute exact, normalized, and source-level overlap counts between splits."""
    train_exact = {r["text"] for r in train_records}
    eval_exact = {r["text"] for r in eval_records}
    train_norm = {normalize_sms_text(r["text"]) for r in train_records}
    eval_norm = {normalize_sms_text(r["text"]) for r in eval_records}
    train_sources = {r["source"] for r in train_records}
    eval_sources = {r["source"] for r in eval_records}
    return {
        "exact_overlap": len(train_exact & eval_exact),
        "normalized_overlap": len(train_norm & eval_norm),
        "source_overlap": len(train_sources & eval_sources),
    }


def evaluate_readiness(
    registry: dict[str, Any],
    normalized_hashes_by_dataset: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    """Strictly evaluate whether accepted non-eval datasets meet all readiness gates.

    Every dataset counted toward readiness MUST supply actual normalized SHA-256
    message hash evidence via ``normalized_hashes_by_dataset``. Declared audit
    metadata alone never substitutes for actual hash evidence, and mismatched
    counts fail closed.
    """
    schema_errors = validate_registry(registry)
    if schema_errors:
        raise ValueError(f"Invalid dataset registry: {schema_errors}")

    min_rows, min_regions, min_per_region, require_commercial = _validate_readiness_requirements(
        registry.get("proposed_readiness_requirements")
    )

    has_hash_map = isinstance(normalized_hashes_by_dataset, dict)
    usable_rows_by_region: dict[str, int] = {}
    excluded: dict[str, list[str]] = {}
    seen_hashes: set[str] = set()
    cross_dataset_duplicates_removed = 0

    for entry in registry["datasets"]:
        ds_id = str(entry["id"])
        reasons = _dataset_exclusion_reasons(entry, require_commercial=require_commercial)
        if reasons:
            excluded[ds_id] = reasons
            continue

        if not has_hash_map:
            excluded[ds_id] = ["missing_normalized_hash_evidence"]
            continue

        ds_hashes = normalized_hashes_by_dataset.get(ds_id)
        if not isinstance(ds_hashes, set) or not ds_hashes:
            excluded[ds_id] = ["missing_normalized_hashes_for_dedup"]
            continue

        if not all(isinstance(h, str) and _SHA256_RE.match(h) for h in ds_hashes):
            excluded[ds_id] = ["invalid_normalized_hash_digest"]
            continue

        audit_unique = int(entry["overlap_audit"]["unique_normalized_hashes"])
        if len(ds_hashes) != audit_unique:
            excluded[ds_id] = ["hash_count_mismatch"]
            continue

        region = str(entry["region"]).strip()
        unique_new = ds_hashes - seen_hashes
        cross_dataset_duplicates_removed += len(ds_hashes) - len(unique_new)
        seen_hashes.update(unique_new)
        effective_rows = min(int(entry["transactional_ham_rows"]), len(unique_new))

        if effective_rows > 0:
            usable_rows_by_region[region] = usable_rows_by_region.get(region, 0) + effective_rows

    total_usable = sum(usable_rows_by_region.values())
    qualifying_regions = sorted(r for r, c in usable_rows_by_region.items() if c >= min_per_region)

    if total_usable >= min_rows and len(qualifying_regions) >= min_regions:
        decision = "DATA_READY_FOR_EXPERIMENTS"
    elif total_usable >= min_per_region and len(qualifying_regions) >= 1:
        decision = "DATA_PARTIALLY_READY"
    else:
        decision = "DATA_INSUFFICIENT"

    return {
        "decision": decision,
        "usable_accepted_transactional_rows": total_usable,
        "usable_rows_by_region": dict(sorted(usable_rows_by_region.items())),
        "qualifying_regions": qualifying_regions,
        "cross_dataset_duplicates_removed": cross_dataset_duplicates_removed,
        "min_legitimate_transactional_rows": min_rows,
        "min_distinct_regions": min_regions,
        "min_rows_per_region": min_per_region,
        "require_commercial_use_allowed": require_commercial,
        "missing_rows": max(0, min_rows - total_usable),
        "missing_regions": max(0, min_regions - len(qualifying_regions)),
        "excluded_datasets": excluded,
    }
