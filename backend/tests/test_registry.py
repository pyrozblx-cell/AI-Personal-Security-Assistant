import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest

from app.core.config import Settings
from app.ml.approved_types import APPROVED_MODEL_TYPES
from app.ml.registry import (
    MESSAGE_MODEL_SPEC,
    URL_MODEL_SPEC,
    ModelRegistry,
    _resolve_safe_artifact_paths,
)

VALID_URL_HASH = "a" * 64
VALID_MSG_HASH = "b" * 64
EXPECTED_URL_FEATURES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "num_dots",
    "num_digits",
    "digit_ratio",
    "num_hyphens",
    "num_slashes",
    "num_special_chars",
    "has_at_symbol",
    "is_https",
    "is_ip_address",
    "is_punycode_or_non_ascii",
    "is_url_shortener",
    "has_suspicious_tld",
    "has_unusual_port",
    "num_query_params",
    "has_suspicious_keyword",
    "has_non_official_brand_token",
    "hostname_entropy",
]


def _make_artifact_files(root: Path, subdir: str) -> Path:
    artifact_dir = root / subdir
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "model.skops").write_bytes(b"mock-skops-content")
    (artifact_dir / "metadata.json").write_text("{}", encoding="utf-8")
    return artifact_dir


def _valid_url_meta() -> dict[str, object]:
    return {
        "artifact_format": "skops",
        "model_name": "phishing_url_classifier",
        "model_version": "url-v1.0.0",
        "selected_model": "hist_gradient_boosting",
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "preprocessing": {"offline_only": True, "url_fetcher": False},
        "feature_names": list(EXPECTED_URL_FEATURES),
    }


def _valid_msg_meta() -> dict[str, object]:
    return {
        "artifact_format": "skops",
        "model_name": "scam_message_classifier",
        "model_version": "msg-v1.0.0",
        "selected_model": "tfidf_linear_svc_calibrated",
        "label_mapping": {"0": "legitimate_ham", "1": "spam_scam"},
        "preprocessing": {
            "preprocessor": "app.ml.features.preprocess_message",
            "tfidf_ngram_range": [1, 2],
            "tfidf_min_df": 2,
            "tfidf_max_features": 20000,
            "tfidf_sublinear_tf": True,
        },
    }


def _mock_model(classes=None):
    return SimpleNamespace(classes_=[0, 1] if classes is None else classes)


def _fake_artifacts_module(load_fn) -> ModuleType:
    """Create a stub app.ml.artifacts module so mock tests do not trigger skops/sklearn DLLs."""
    mod = ModuleType("app.ml.artifacts")
    mod.load_model_artifact = load_fn  # type: ignore[attr-defined]
    return mod


def _fake_features_module() -> ModuleType:
    """Create a stub app.ml.features module so patch.dict never evicts NumPy from sys.modules."""
    mod = ModuleType("app.ml.features")
    mod.URL_FEATURE_NAMES = tuple(EXPECTED_URL_FEATURES)  # type: ignore[attr-defined]
    return mod


def _fake_ml_modules(load_fn) -> dict[str, ModuleType]:
    return {
        "app.ml.artifacts": _fake_artifacts_module(load_fn),
        "app.ml.features": _fake_features_module(),
    }


# --- 1. Default-off & zero heavy imports ---


def test_ml_disabled_by_default_and_reports_disabled():
    settings = Settings()
    assert settings.enable_ml is False

    registry = ModelRegistry(settings)
    registry.load()

    assert registry.url_entry.state == "disabled"
    assert registry.message_entry.state == "disabled"
    assert registry.url_entry.is_loaded is False
    assert registry.message_entry.is_loaded is False
    assert registry.public_health_status() == {
        "enabled": False,
        "url_model": "disabled",
        "message_model": "disabled",
    }


def test_fresh_subprocess_disabled_does_not_import_ml_or_pandas():
    backend_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["ENABLE_ML"] = "false"
    env["PYTHONPATH"] = str(backend_dir)

    code = (
        "import sys; "
        "import app.main, app.ml.registry, app.ml.approved_types; "
        "from app.core.config import Settings; "
        "from app.ml.registry import ModelRegistry; "
        "r = ModelRegistry(Settings(enable_ml=False)); r.load(); "
        "forbidden = [m for m in ('pandas', 'numpy', 'sklearn', 'skops') if m in sys.modules]; "
        "assert not forbidden, f'Unexpected heavy imports: {forbidden}'"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"


def test_fresh_subprocess_features_does_not_import_pandas():
    backend_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(backend_dir)

    code = (
        "import sys; "
        "import app.ml.features; "
        "assert 'pandas' not in sys.modules, 'pandas must not be imported by app.ml.features'"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"


# --- 2. Successful independent loading (mocked loader) & single-load lifecycle ---


def test_both_models_load_independently_and_only_once(tmp_path: Path):
    _make_artifact_files(tmp_path, "url-classification")
    _make_artifact_files(tmp_path, "scam-detection")

    calls: list[tuple[str, str, frozenset[str]]] = []

    def fake_load(artifact_dir, artifact_name="model.skops", expected_sha256=None, approved_types=()):
        calls.append((artifact_dir.name, str(expected_sha256), frozenset(approved_types)))
        if artifact_dir.name == "url-classification":
            return _mock_model([0, 1]), _valid_url_meta()
        return _mock_model([0, 1]), _valid_msg_meta()

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)

    with patch.dict(sys.modules, _fake_ml_modules(fake_load)):
        registry.load()
        registry.load()  # Must be idempotent — no second load!

    assert len(calls) == 2
    assert calls[0] == ("url-classification", VALID_URL_HASH, APPROVED_MODEL_TYPES["url-classification"])
    assert calls[1] == ("scam-detection", VALID_MSG_HASH, APPROVED_MODEL_TYPES["scam-detection"])
    assert registry.url_entry.is_loaded is True
    assert registry.url_entry.positive_class_index == 1
    assert registry.url_entry.model_version == "url-v1.0.0"
    assert registry.message_entry.is_loaded is True
    assert registry.message_entry.positive_class_index == 1
    assert registry.message_entry.model_version == "msg-v1.0.0"

    health = registry.public_health_status()
    assert health == {"enabled": True, "url_model": "loaded", "message_model": "loaded"}
    assert str(tmp_path) not in str(health)
    assert VALID_URL_HASH not in str(health)


def test_url_failure_does_not_block_message_model(tmp_path: Path):
    _make_artifact_files(tmp_path, "url-classification")
    _make_artifact_files(tmp_path, "scam-detection")

    def fake_load(artifact_dir, **_kwargs):
        if artifact_dir.name == "url-classification":
            raise ValueError("Model artifact SHA-256 does not match caller's expected checksum.")
        return _mock_model([0, 1]), _valid_msg_meta()

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    with patch.dict(sys.modules, _fake_ml_modules(fake_load)):
        registry.load()

    assert registry.url_entry.state == "hash_mismatch"
    assert registry.url_entry.public_state == "unavailable"
    assert registry.message_entry.is_loaded is True
    assert registry.public_health_status() == {
        "enabled": True,
        "url_model": "unavailable",
        "message_model": "loaded",
    }


def test_message_failure_does_not_block_url_model(tmp_path: Path):
    _make_artifact_files(tmp_path, "url-classification")
    _make_artifact_files(tmp_path, "scam-detection")

    def fake_load(artifact_dir, **_kwargs):
        if artifact_dir.name == "scam-detection":
            raise ValueError("Refusing to load model with unapproved types not authorized by caller: ['os.system']")
        return _mock_model([0, 1]), _valid_url_meta()

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    with patch.dict(sys.modules, _fake_ml_modules(fake_load)):
        registry.load()

    assert registry.url_entry.is_loaded is True
    assert registry.message_entry.state == "unapproved_type"
    assert registry.message_entry.public_state == "unavailable"


# --- 3. Hash pins, missing artifacts, path traversal & symlink escape ---


@pytest.mark.parametrize(
    "pin,expected_state",
    [
        (None, "missing_hash_pin"),
        ("", "missing_hash_pin"),
        ("   ", "missing_hash_pin"),
        ("not-a-hex-hash", "invalid_hash_pin"),
        ("A" * 64, "invalid_hash_pin"),
        ("a" * 63, "invalid_hash_pin"),
    ],
)
def test_missing_and_malformed_hash_pins_fail_closed(tmp_path: Path, pin, expected_state):
    _make_artifact_files(tmp_path, "url-classification")
    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=pin,
        message_model_sha256=None,
    )
    registry = ModelRegistry(settings)
    registry.load()
    assert registry.url_entry.state == expected_state
    assert registry.url_entry.is_loaded is False


def test_missing_artifact_fails_closed(tmp_path: Path):
    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    registry.load()
    assert registry.url_entry.state == "missing_artifact"
    assert registry.message_entry.state == "missing_artifact"


def test_path_traversal_spec_rejected(tmp_path: Path):
    bad_spec = URL_MODEL_SPEC.__class__(
        **{**URL_MODEL_SPEC.__dict__, "subdir": "../escape"}
    )
    assert _resolve_safe_artifact_paths(tmp_path, bad_spec) is None

    abs_spec = URL_MODEL_SPEC.__class__(
        **{**URL_MODEL_SPEC.__dict__, "subdir": str(tmp_path / "abs")}
    )
    assert _resolve_safe_artifact_paths(tmp_path, abs_spec) is None


def test_symlink_escape_rejected(tmp_path: Path):
    models_root = tmp_path / "models"
    models_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "model.skops").write_bytes(b"evil")
    (outside / "metadata.json").write_text("{}", encoding="utf-8")

    link_dir = models_root / "url-classification"
    try:
        link_dir.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"OS does not allow creating symlinks in this test context: {exc}")

    assert _resolve_safe_artifact_paths(models_root, URL_MODEL_SPEC) is None

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(models_root),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    registry.load()
    assert registry.url_entry.state == "path_violation"
    assert registry.url_entry.is_loaded is False


def test_resolved_path_outside_root_rejected_simulated(tmp_path: Path):
    """Cross-platform check for symlink-escape rejection even when OS forbids creating symlinks."""
    models_root = tmp_path / "models"
    _make_artifact_files(models_root, "url-classification")
    outside = tmp_path / "outside"
    outside.mkdir()

    orig_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == models_root / "url-classification":
            return outside
        return orig_resolve(self, strict=strict)

    with patch.object(Path, "resolve", fake_resolve):
        assert _resolve_safe_artifact_paths(models_root, URL_MODEL_SPEC) is None


# --- 4. Strict metadata & classes_ compatibility validation ---


@pytest.mark.parametrize(
    "field,bad_value",
    [
        ("artifact_format", "pickle"),
        ("model_name", "wrong_classifier"),
        ("model_version", "url-v9.9.9"),
        ("selected_model", "random_forest"),
        ("label_mapping", {"0": "phishing", "1": "legitimate"}),
        ("preprocessing", {"offline_only": False, "url_fetcher": True}),
        ("feature_names", list(reversed(EXPECTED_URL_FEATURES))),
        ("feature_names", EXPECTED_URL_FEATURES[:-1]),
    ],
)
def test_url_metadata_mismatch_rejected(tmp_path: Path, field, bad_value):
    _make_artifact_files(tmp_path, "url-classification")
    bad_meta = _valid_url_meta()
    bad_meta[field] = bad_value

    def fake_load(**_kwargs):
        return _mock_model([0, 1]), bad_meta

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
    )
    registry = ModelRegistry(settings)
    with patch.dict(sys.modules, _fake_ml_modules(fake_load)):
        registry.load()

    assert registry.url_entry.state == "incompatible_metadata"
    assert registry.url_entry.is_loaded is False


@pytest.mark.parametrize(
    "field,bad_value",
    [
        ("model_name", "wrong_msg_model"),
        ("model_version", "msg-v2.0.0"),
        ("selected_model", "tfidf_logreg"),
        ("label_mapping", {"0": "spam", "1": "ham"}),
        (
            "preprocessing",
            {
                "preprocessor": "app.ml.features.other",
                "tfidf_ngram_range": [1, 2],
                "tfidf_min_df": 2,
                "tfidf_max_features": 20000,
                "tfidf_sublinear_tf": True,
            },
        ),
    ],
)
def test_message_metadata_mismatch_rejected(tmp_path: Path, field, bad_value):
    _make_artifact_files(tmp_path, "scam-detection")
    bad_meta = _valid_msg_meta()
    bad_meta[field] = bad_value

    def fake_load(**_kwargs):
        return _mock_model([0, 1]), bad_meta

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    with patch.dict(sys.modules, {"app.ml.artifacts": _fake_artifacts_module(fake_load)}):
        registry.load()

    assert registry.message_entry.state == "incompatible_metadata"
    assert registry.message_entry.is_loaded is False


@pytest.mark.parametrize(
    "bad_classes",
    [
        None,
        [1, 0],
        [0, 1, 2],
        ["0", "1"],
        [False, True],
        [0],
    ],
)
def test_invalid_classes_rejected(tmp_path: Path, bad_classes):
    _make_artifact_files(tmp_path, "scam-detection")
    model = SimpleNamespace() if bad_classes is None else _mock_model(bad_classes)

    def fake_load(**_kwargs):
        return model, _valid_msg_meta()

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    with patch.dict(sys.modules, {"app.ml.artifacts": _fake_artifacts_module(fake_load)}):
        registry.load()

    assert registry.message_entry.state == "incompatible_metadata"
    assert registry.message_entry.is_loaded is False


# --- 5. Dependency-unavailable fallback (ImportError / OSError) ---


@pytest.mark.parametrize("exc", [ImportError("no skops"), OSError("Application Control blocked DLL")])
def test_dependency_unavailable_fails_closed(tmp_path: Path, exc):
    _make_artifact_files(tmp_path, "url-classification")
    _make_artifact_files(tmp_path, "scam-detection")

    settings = Settings(
        enable_ml=True,
        ml_models_dir=str(tmp_path),
        url_model_sha256=VALID_URL_HASH,
        message_model_sha256=VALID_MSG_HASH,
    )
    registry = ModelRegistry(settings)
    orig_import = __import__

    def blocked_import(name, *args, **kwargs):
        if name == "app.ml.artifacts":
            raise exc
        return orig_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=blocked_import):
        registry.load()

    assert registry.url_entry.state == "dependency_unavailable"
    assert registry.message_entry.state == "dependency_unavailable"
    assert registry.public_health_status() == {
        "enabled": True,
        "url_model": "unavailable",
        "message_model": "unavailable",
    }


def test_registry_specs_match_approved_types_keys():
    assert URL_MODEL_SPEC.subdir in APPROVED_MODEL_TYPES
    assert MESSAGE_MODEL_SPEC.subdir in APPROVED_MODEL_TYPES
