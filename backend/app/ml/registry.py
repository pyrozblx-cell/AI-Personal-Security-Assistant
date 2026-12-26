import logging
import numbers
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from app.core.config import Settings
from app.ml.approved_types import APPROVED_MODEL_TYPES

logger = logging.getLogger("security_assistant.ml.registry")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PROJECT_ROOT = Path(__file__).resolve().parents[3]

InternalModelState = Literal[
    "disabled",
    "loaded",
    "missing_hash_pin",
    "invalid_hash_pin",
    "missing_artifact",
    "path_violation",
    "dependency_unavailable",
    "hash_mismatch",
    "invalid_metadata",
    "unapproved_type",
    "incompatible_metadata",
    "load_error",
]

PublicModelState = Literal["disabled", "loaded", "unavailable"]


@dataclass(frozen=True)
class ModelSpec:
    """Strict runtime compatibility specification for a promoted ML model."""

    key: str
    subdir: str
    artifact_name: str
    model_name: str
    supported_versions: frozenset[str]
    allowed_estimators: frozenset[str]
    expected_label_mapping: dict[str, str]
    expected_preprocessing: dict[str, object]
    require_url_feature_names: bool


URL_MODEL_SPEC = ModelSpec(
    key="url",
    subdir="url-classification",
    artifact_name="model.skops",
    model_name="phishing_url_classifier",
    supported_versions=frozenset({"url-v1.0.0"}),
    allowed_estimators=frozenset({"hist_gradient_boosting"}),
    expected_label_mapping={"0": "legitimate", "1": "phishing"},
    expected_preprocessing={"offline_only": True, "url_fetcher": False},
    require_url_feature_names=True,
)

MESSAGE_MODEL_SPEC = ModelSpec(
    key="message",
    subdir="scam-detection",
    artifact_name="model.skops",
    model_name="scam_message_classifier",
    supported_versions=frozenset({"msg-v1.0.0"}),
    allowed_estimators=frozenset({"tfidf_linear_svc_calibrated"}),
    expected_label_mapping={"0": "legitimate_ham", "1": "spam_scam"},
    expected_preprocessing={
        "preprocessor": "app.ml.features.preprocess_message",
        "tfidf_ngram_range": [1, 2],
        "tfidf_min_df": 2,
        "tfidf_max_features": 20000,
        "tfidf_sublinear_tf": True,
    },
    require_url_feature_names=False,
)


@dataclass(frozen=True)
class ModelEntry:
    """Immutable loaded-model record stored in memory inside ``ModelRegistry``."""

    spec: ModelSpec
    state: InternalModelState
    model: Any = None
    metadata: dict[str, Any] | None = None
    model_version: str | None = None
    positive_class_index: int | None = None

    @property
    def is_loaded(self) -> bool:
        return self.state == "loaded" and self.model is not None and self.positive_class_index is not None

    @property
    def public_state(self) -> PublicModelState:
        if self.state == "disabled":
            return "disabled"
        if self.is_loaded:
            return "loaded"
        return "unavailable"


def _is_valid_sha256_pin(value: str | None) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _resolve_safe_artifact_paths(
    models_root: Path,
    spec: ModelSpec,
) -> tuple[Path, Path, Path] | None:
    """Resolve artifact directory and files while blocking traversal and symlink escapes."""
    if not spec.subdir or ".." in Path(spec.subdir).parts or Path(spec.subdir).is_absolute():
        return None

    try:
        resolved_root = models_root.resolve(strict=True)
    except OSError:
        return None

    raw_dir = models_root / spec.subdir
    raw_model = raw_dir / spec.artifact_name
    raw_meta = raw_dir / "metadata.json"

    try:
        resolved_dir = raw_dir.resolve(strict=False)
        resolved_model = raw_model.resolve(strict=False)
        resolved_meta = raw_meta.resolve(strict=False)
    except OSError:
        return None

    if not resolved_dir.is_relative_to(resolved_root):
        return None
    if not resolved_model.is_relative_to(resolved_dir):
        return None
    if not resolved_meta.is_relative_to(resolved_dir):
        return None

    return resolved_dir, resolved_model, resolved_meta


def _validate_compatibility(
    model: Any,
    metadata: dict[str, Any],
    spec: ModelSpec,
    expected_url_feature_names: list[str] | None,
) -> tuple[bool, int | None, str]:
    """Validate metadata compatibility, class ordering, and positive-class index."""
    if metadata.get("artifact_format") != "skops":
        return False, None, "artifact_format"
    if metadata.get("model_name") != spec.model_name:
        return False, None, "model_name"
    if metadata.get("model_version") not in spec.supported_versions:
        return False, None, "model_version"
    if metadata.get("selected_model") not in spec.allowed_estimators:
        return False, None, "selected_model"
    if metadata.get("label_mapping") != spec.expected_label_mapping:
        return False, None, "label_mapping"
    if metadata.get("preprocessing") != spec.expected_preprocessing:
        return False, None, "preprocessing"

    if spec.require_url_feature_names:
        meta_features = metadata.get("feature_names")
        if (
            not isinstance(meta_features, list)
            or not all(isinstance(item, str) for item in meta_features)
            or meta_features != expected_url_feature_names
        ):
            return False, None, "feature_names"

    # Explicitly validate binary classes_ ordering without importing numpy at module top level.
    raw_classes = getattr(model, "classes_", None)
    if raw_classes is None:
        return False, None, "missing_classes"
    try:
        class_list = list(raw_classes)
    except TypeError:
        return False, None, "invalid_classes"

    if len(class_list) != 2:
        return False, None, "classes_length"
    if any(isinstance(item, bool) or not isinstance(item, numbers.Integral) for item in class_list):
        return False, None, "classes_type"
    int_classes = [int(item) for item in class_list]
    if int_classes != [0, 1]:
        return False, None, "classes_order"

    pos_idx = int_classes.index(1)
    return True, pos_idx, ""


def _classify_loader_error(exc: Exception) -> InternalModelState:
    msg = str(exc).lower()
    if "sha-256" in msg:
        return "hash_mismatch"
    if "unapproved types" in msg or "unexpected types" in msg:
        return "unapproved_type"
    if "metadata.json" in msg or "trusted_types" in msg or "artifact_sha256" in msg:
        return "invalid_metadata"
    return "load_error"


class ModelRegistry:
    """Thread-safe, load-once registry managing URL and message models independently."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._lock = threading.Lock()
        self._loaded = False
        self._url_entry = ModelEntry(spec=URL_MODEL_SPEC, state="disabled")
        self._message_entry = ModelEntry(spec=MESSAGE_MODEL_SPEC, state="disabled")

    @property
    def url_entry(self) -> ModelEntry:
        return self._url_entry

    @property
    def message_entry(self) -> ModelEntry:
        return self._message_entry

    @property
    def enabled(self) -> bool:
        return bool(self._settings.enable_ml)

    def load(self) -> None:
        """Load configured models once during application startup (idempotent)."""
        with self._lock:
            if self._loaded:
                return
            self._loaded = True

            if not self._settings.enable_ml:
                self._url_entry = ModelEntry(spec=URL_MODEL_SPEC, state="disabled")
                self._message_entry = ModelEntry(spec=MESSAGE_MODEL_SPEC, state="disabled")
                return

            models_root = (
                Path(self._settings.ml_models_dir).expanduser()
                if self._settings.ml_models_dir
                else _PROJECT_ROOT / "ml-models"
            )
            self._url_entry = self._load_one(
                models_root=models_root,
                spec=URL_MODEL_SPEC,
                hash_pin=self._settings.url_model_sha256,
            )
            self._message_entry = self._load_one(
                models_root=models_root,
                spec=MESSAGE_MODEL_SPEC,
                hash_pin=self._settings.message_model_sha256,
            )

    def _load_one(
        self,
        models_root: Path,
        spec: ModelSpec,
        hash_pin: str | None,
    ) -> ModelEntry:
        if hash_pin is None or not hash_pin.strip():
            logger.warning("ML model skipped: missing hash pin", extra={"ml_status": "missing_hash_pin"})
            return ModelEntry(spec=spec, state="missing_hash_pin")

        normalized_pin = hash_pin.strip()
        if not _is_valid_sha256_pin(normalized_pin):
            logger.warning("ML model skipped: invalid hash pin format", extra={"ml_status": "invalid_hash_pin"})
            return ModelEntry(spec=spec, state="invalid_hash_pin")

        # Distinguish path traversal/symlink escape from simply missing files.
        raw_dir = models_root / spec.subdir
        raw_model = raw_dir / spec.artifact_name
        raw_meta = raw_dir / "metadata.json"
        if not models_root.exists():
            logger.warning("ML model skipped: models directory missing", extra={"ml_status": "missing_artifact"})
            return ModelEntry(spec=spec, state="missing_artifact")

        safe_paths = _resolve_safe_artifact_paths(models_root, spec)
        if safe_paths is None:
            logger.warning("ML model refused: path violation detected", extra={"ml_status": "path_violation"})
            return ModelEntry(spec=spec, state="path_violation")

        resolved_dir, resolved_model, resolved_meta = safe_paths
        if not raw_model.is_file() or not raw_meta.is_file():
            logger.warning("ML model skipped: artifact files missing", extra={"ml_status": "missing_artifact"})
            return ModelEntry(spec=spec, state="missing_artifact")
        if not resolved_model.is_file() or not resolved_meta.is_file():
            logger.warning("ML model refused: invalid resolved artifact path", extra={"ml_status": "path_violation"})
            return ModelEntry(spec=spec, state="path_violation")

        approved_types = APPROVED_MODEL_TYPES.get(spec.subdir, frozenset())

        # Lazy import so ENABLE_ML=false never pulls in NumPy, scikit-learn, or skops.
        try:
            from app.ml.artifacts import load_model_artifact

            expected_url_features: list[str] | None = None
            if spec.require_url_feature_names:
                from app.ml.features import URL_FEATURE_NAMES

                expected_url_features = list(URL_FEATURE_NAMES)
        except (ImportError, OSError) as exc:
            logger.warning(
                "ML model skipped: inference dependencies unavailable",
                extra={"ml_status": "dependency_unavailable", "error_type": type(exc).__name__},
            )
            return ModelEntry(spec=spec, state="dependency_unavailable")

        try:
            model, metadata = load_model_artifact(
                artifact_dir=resolved_dir,
                artifact_name=spec.artifact_name,
                expected_sha256=normalized_pin,
                approved_types=approved_types,
            )
        # Intentionally fail closed on any loader exception so an optional model
        # (corrupt zip, bad metadata, skops/runtime error) never crashes startup.
        except Exception as exc:  # noqa: BLE001
            state = _classify_loader_error(exc)
            logger.warning(
                "ML model failed safe loading",
                extra={"ml_status": state, "error_type": type(exc).__name__},
            )
            return ModelEntry(spec=spec, state=state)

        compatible, pos_idx, reason = _validate_compatibility(
            model=model,
            metadata=metadata,
            spec=spec,
            expected_url_feature_names=expected_url_features,
        )
        if not compatible or pos_idx is None:
            logger.warning(
                "ML model rejected: incompatible metadata or classes",
                extra={"ml_status": "incompatible_metadata", "error_type": reason},
            )
            return ModelEntry(spec=spec, state="incompatible_metadata")

        version = str(metadata["model_version"])
        logger.info(
            "ML model loaded safely",
            extra={"ml_status": "loaded", "model_version": version},
        )
        return ModelEntry(
            spec=spec,
            state="loaded",
            model=model,
            metadata=metadata,
            model_version=version,
            positive_class_index=pos_idx,
        )

    def public_health_status(self) -> dict[str, object]:
        """Return non-sensitive model states suitable for a public health endpoint."""
        return {
            "enabled": self.enabled,
            "url_model": self._url_entry.public_state,
            "message_model": self._message_entry.public_state,
        }
