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

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s\-()]{8,}\d)(?!\d)")


def load_registry(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_registry(registry: dict[str, Any]) -> list[str]:
    """Validate provenance schema, statuses, URLs, and SHA-256 formatting."""
    errors: list[str] = []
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
        if ds_id in seen_ids:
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
        count = entry.get("transactional_ham_rows")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            errors.append(f"{ds_id}: transactional_ham_rows must be a non-negative int")
    return errors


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


def evaluate_readiness(registry: dict[str, Any]) -> dict[str, Any]:
    """Evaluate whether accepted non-eval training datasets meet pre-declared requirements."""
    reqs = registry["proposed_readiness_requirements"]
    min_rows = int(reqs["min_legitimate_transactional_rows"])
    min_regions = int(reqs["min_distinct_regions"])
    min_per_region = int(reqs["min_rows_per_region"])

    usable_rows_by_region: dict[str, int] = {}
    for entry in registry["datasets"]:
        # Never consume the untouched independent evaluation set for training.
        if entry["role"] == "untouched_independent_evaluation_only":
            continue
        if entry["status"] != "ACCEPTED":
            continue
        if entry["synthetic_status"] != "human_collected":
            continue
        rows = int(entry["transactional_ham_rows"])
        if rows > 0:
            region = str(entry["region"])
            usable_rows_by_region[region] = usable_rows_by_region.get(region, 0) + rows

    total_usable = sum(usable_rows_by_region.values())
    qualifying_regions = [r for r, c in usable_rows_by_region.items() if c >= min_per_region]

    if total_usable >= min_rows and len(qualifying_regions) >= min_regions:
        decision = "DATA_READY_FOR_EXPERIMENTS"
    elif total_usable >= min_per_region and len(qualifying_regions) >= 1:
        decision = "DATA_PARTIALLY_READY"
    else:
        decision = "DATA_INSUFFICIENT"

    return {
        "decision": decision,
        "usable_accepted_transactional_rows": total_usable,
        "qualifying_regions": sorted(qualifying_regions),
        "missing_rows": max(0, min_rows - total_usable),
        "missing_regions": max(0, min_regions - len(qualifying_regions)),
    }
