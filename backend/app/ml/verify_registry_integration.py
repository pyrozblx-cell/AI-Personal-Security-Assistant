r"""Clean inference-only integration check verifying ModelRegistry loads real .skops artifacts.

Intended to run inside a fresh Python 3.12 virtual environment containing ONLY
``backend/requirements-inference.txt`` (no pandas, no mocks, no stubs).

Usage (from backend/ directory):
    python -m app.ml.verify_registry_integration
"""

import importlib.util
import json
import math
import sys
from pathlib import Path

from app.core.config import Settings
from app.ml.features import extract_url_feature_matrix, preprocess_message
from app.ml.registry import ModelRegistry

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MODELS_DIR = PROJECT_ROOT / "ml-models"

EXPECTED_URL_VERSION = "url-v1.0.0"
EXPECTED_MSG_VERSION = "msg-v1.0.0"
SAMPLE_URL = "https://evilpaypal.com/login?verify=1"
SAMPLE_MESSAGE = "URGENT! You have won a free cash prize. Call 999999 immediately to claim."


def verify_real_registry_integration(models_dir: Path = DEFAULT_MODELS_DIR) -> None:
    if importlib.util.find_spec("pandas") is not None:
        raise AssertionError("pandas must NOT be installed in the clean inference-only environment.")
    if "pandas" in sys.modules:
        raise AssertionError("pandas must NOT be imported during inference verification.")

    url_dir = models_dir / "url-classification"
    msg_dir = models_dir / "scam-detection"
    for artifact_dir in (url_dir, msg_dir):
        if not (artifact_dir / "model.skops").is_file():
            raise FileNotFoundError(f"Missing real model artifact: {artifact_dir / 'model.skops'}")
        if not (artifact_dir / "metadata.json").is_file():
            raise FileNotFoundError(f"Missing metadata file: {artifact_dir / 'metadata.json'}")

    url_meta = json.loads((url_dir / "metadata.json").read_text(encoding="utf-8"))
    msg_meta = json.loads((msg_dir / "metadata.json").read_text(encoding="utf-8"))

    url_pin = url_meta["artifact_sha256"]
    msg_pin = msg_meta["artifact_sha256"]

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(models_dir),
        url_model_sha256=url_pin,
        message_model_sha256=msg_pin,
    )
    registry = ModelRegistry(settings)
    registry.load()

    url_entry = registry.url_entry
    msg_entry = registry.message_entry

    assert url_entry.state == "loaded", f"URL model failed to load: state={url_entry.state}"
    assert msg_entry.state == "loaded", f"Message model failed to load: state={msg_entry.state}"
    assert url_entry.is_loaded and url_entry.public_state == "loaded"
    assert msg_entry.is_loaded and msg_entry.public_state == "loaded"

    assert url_entry.model_version == EXPECTED_URL_VERSION, url_entry.model_version
    assert msg_entry.model_version == EXPECTED_MSG_VERSION, msg_entry.model_version

    url_classes = [int(c) for c in list(url_entry.model.classes_)]
    msg_classes = [int(c) for c in list(msg_entry.model.classes_)]
    assert url_classes == [0, 1], f"Unexpected URL classes_: {url_classes}"
    assert msg_classes == [0, 1], f"Unexpected message classes_: {msg_classes}"
    assert url_entry.positive_class_index == url_classes.index(1) == 1
    assert msg_entry.positive_class_index == msg_classes.index(1) == 1

    assert registry.public_health_status() == {
        "enabled": True,
        "url_model": "loaded",
        "message_model": "loaded",
    }

    # Verify load() is strictly idempotent (models are not reloaded).
    url_model_obj = url_entry.model
    msg_model_obj = msg_entry.model
    registry.load()
    assert registry.url_entry.model is url_model_obj
    assert registry.message_entry.model is msg_model_obj

    # Real URL prediction using the actual feature extractor and loaded skops artifact.
    X_url = extract_url_feature_matrix([SAMPLE_URL])
    assert X_url.shape == (1, 22), f"Unexpected URL feature matrix shape: {X_url.shape}"
    url_score = float(url_entry.model.predict_proba(X_url)[0, url_entry.positive_class_index])
    assert math.isfinite(url_score) and 0.0 <= url_score <= 1.0, f"Invalid URL score: {url_score}"

    # Real message prediction using the actual preprocessor and loaded skops pipeline.
    X_msg = [preprocess_message(SAMPLE_MESSAGE)]
    msg_score = float(msg_entry.model.predict_proba(X_msg)[0, msg_entry.positive_class_index])
    assert math.isfinite(msg_score) and 0.0 <= msg_score <= 1.0, f"Invalid message score: {msg_score}"

    assert "pandas" not in sys.modules, "pandas was unexpectedly imported during prediction."

    print(f"OK real URL model loaded: version={url_entry.model_version} sha256={url_pin} pos_idx={url_entry.positive_class_index} classes={url_classes}")
    print(f"OK real URL prediction: input={SAMPLE_URL!r} score={url_score:.6f}")
    print(f"OK real message model loaded: version={msg_entry.model_version} sha256={msg_pin} pos_idx={msg_entry.positive_class_index} classes={msg_classes}")
    print(f"OK real message prediction: input={SAMPLE_MESSAGE!r} score={msg_score:.6f}")
    print("OK registry load-once idempotency verified (identical model object instances)")
    print("OK pandas not installed and not imported in clean inference-only environment")


if __name__ == "__main__":
    verify_real_registry_integration()
