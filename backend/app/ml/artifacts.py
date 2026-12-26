import hashlib
import json
from pathlib import Path
from typing import Any

import skops.io as sio


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
) -> tuple[Any, dict[str, Any]]:
    """Safely load a skops model after verifying SHA-256 integrity and trusted types.

    Refuses to load artifacts whose digest mismatches or whose type graph contains
    types outside the recorded ``trusted_types`` allowlist.
    """
    metadata_path = artifact_dir / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    model_path = artifact_dir / artifact_name

    recorded_hash = metadata.get("artifact_sha256")
    actual_hash = sha256_file(model_path)
    if expected_sha256 and actual_hash != expected_sha256:
        raise ValueError("Model artifact SHA-256 does not match caller's expected checksum.")
    if recorded_hash and actual_hash != recorded_hash:
        raise ValueError("Model artifact SHA-256 does not match metadata.json.")

    allowed_types = list(metadata.get("trusted_types", []))
    file_types = set(sio.get_untrusted_types(file=model_path))
    unexpected = file_types - set(allowed_types)
    if unexpected:
        raise ValueError(f"Refusing to load model with unexpected types: {sorted(unexpected)}")

    model = sio.load(model_path, trusted=allowed_types)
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
