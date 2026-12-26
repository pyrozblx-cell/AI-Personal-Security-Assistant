import hashlib
import json
import re
from collections.abc import Collection
from pathlib import Path
from typing import Any

import skops.io as sio

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_metadata_schema(metadata: object) -> tuple[str, list[str]]:
    """Validate required integrity and type-allowlist fields in metadata.json."""
    if not isinstance(metadata, dict):
        raise TypeError("Model metadata.json must be a JSON object.")

    recorded_hash = metadata.get("artifact_sha256")
    if not isinstance(recorded_hash, str) or not _SHA256_HEX_RE.match(recorded_hash):
        raise ValueError("Model metadata.json is missing a valid 64-character SHA-256 'artifact_sha256'.")

    if "trusted_types" not in metadata:
        raise ValueError("Model metadata.json is missing required 'trusted_types' list.")
    trusted_types = metadata["trusted_types"]
    if not isinstance(trusted_types, list) or not all(
        isinstance(item, str) and item.strip() for item in trusted_types
    ):
        raise ValueError("Model metadata.json 'trusted_types' must be a list of non-empty type name strings.")

    return recorded_hash, [item.strip() for item in trusted_types]


def save_model_artifact(
    model: Any,
    output_dir: Path,
    metadata: dict[str, Any],
    artifact_name: str = "model.skops",
) -> tuple[Path, Path, str]:
    """Serialize a scikit-learn model safely using skops and record its SHA-256 digest."""
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / artifact_name
    sio.dump(model, model_path)

    digest = sha256_file(model_path)
    untrusted_types = sorted(sio.get_untrusted_types(file=model_path))

    full_metadata = {
        **metadata,
        "artifact_file": artifact_name,
        "artifact_format": "skops",
        "artifact_sha256": digest,
        "trusted_types": untrusted_types,
    }
    metadata_path = output_dir / "metadata.json"
    metadata_path.write_text(json.dumps(full_metadata, indent=2), encoding="utf-8")
    return model_path, metadata_path, digest


def load_model_artifact(
    artifact_dir: Path,
    artifact_name: str = "model.skops",
    expected_sha256: str | None = None,
    approved_types: Collection[str] = (),
) -> tuple[Any, dict[str, Any]]:
    """Safely load a skops model after verifying SHA-256 integrity and type allowlists.

    Security guarantees:
    - Validates ``metadata.json`` schema (``artifact_sha256`` and ``trusted_types``).
    - Requires the artifact file's SHA-256 digest to match ``metadata.json`` (and
      ``expected_sha256`` when provided).
    - Rejects any untrusted type present in the ``.skops`` file that is missing from
      ``metadata["trusted_types"]``.
    - Never blindly trusts arbitrary types merely because they are listed in
      ``metadata.json``: every untrusted type must also appear in the caller-supplied
      ``approved_types`` allowlist (defaults to empty).
    """
    metadata_path = artifact_dir / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    recorded_hash, metadata_trusted = _validate_metadata_schema(metadata)
    model_path = artifact_dir / artifact_name

    actual_hash = sha256_file(model_path)
    if expected_sha256 is not None and actual_hash != expected_sha256:
        raise ValueError("Model artifact SHA-256 does not match caller's expected checksum.")
    if actual_hash != recorded_hash:
        raise ValueError("Model artifact SHA-256 does not match metadata.json.")

    file_types = set(sio.get_untrusted_types(file=model_path))
    unexpected = file_types - set(metadata_trusted)
    if unexpected:
        raise ValueError(f"Refusing to load model with unexpected types: {sorted(unexpected)}")

    caller_approved = set(approved_types)
    unapproved = file_types - caller_approved
    if unapproved:
        raise ValueError(
            "Refusing to load model with unapproved types not authorized by caller: "
            f"{sorted(unapproved)}"
        )

    model = sio.load(model_path, trusted=sorted(file_types & caller_approved))
    return model, metadata


def predict_binary(
    model: Any,
    features: Any,
    metadata: dict[str, Any],
    positive_label: str = "malicious",
    negative_label: str = "legitimate",
) -> list[dict[str, object]]:
    """Produce a structured prediction list from a loaded binary classifier."""
    preds = model.predict(features)
    probs = model.predict_proba(features)[:, 1] if hasattr(model, "predict_proba") else None
    results: list[dict[str, object]] = []
    for idx, pred in enumerate(preds):
        label_int = int(pred)
        results.append(
            {
                "label": label_int,
                "label_name": positive_label if label_int == 1 else negative_label,
                "probability_malicious": round(float(probs[idx]), 6) if probs is not None else None,
                "model_version": metadata.get("model_version", "unknown"),
                "artifact_sha256": metadata.get("artifact_sha256", ""),
            }
        )
    return results
