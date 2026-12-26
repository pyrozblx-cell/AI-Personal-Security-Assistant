"""Integration tests for Module 5 Milestone 3: hybrid API, lifecycle, inference, and safety."""

import io
import json
import logging
import subprocess
import sys
import types
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.registry import MESSAGE_MODEL_SPEC, URL_MODEL_SPEC, ModelEntry, ModelRegistry
from app.services.hybrid_scorer import (
    CRITICAL_FLOORS,
    EMBEDDED_URL_WARNING_THRESHOLD,
    ML_STANDALONE_CAP,
)
from app.services.inference import (
    _extract_positive_score,
    predict_embedded_urls,
    predict_message,
    predict_url,
)

VALID_URL_SHA = "a" * 64
VALID_MSG_SHA = "b" * 64
URL_VERSION = "url-v1.0.0"
MSG_VERSION = "msg-v1.0.0"


class _FakeFeatureMatrix:
    def __init__(self, rows: list[list[float]]) -> None:
        self.rows = rows
        cols = len(rows[0]) if rows else 0
        self.shape = (len(rows), cols)


class _FakeModel:
    def __init__(self, probs_fn, classes=(0, 1)) -> None:
        self._probs_fn = probs_fn
        self.classes_ = list(classes)
        self.calls: list[object] = []

    def predict_proba(self, x):
        self.calls.append(x)
        return self._probs_fn(x)


def _make_loaded_entry(spec, model, version: str, positive_class_index: int = 1) -> ModelEntry:
    return ModelEntry(
        spec=spec,
        state="loaded",
        model=model,
        metadata={"model_version": version, "model_name": spec.model_name},
        model_version=version,
        positive_class_index=positive_class_index,
    )


def _make_unavailable_entry(spec, state: str = "missing_artifact") -> ModelEntry:
    return ModelEntry(spec=spec, state=state)


def _make_disabled_entry(spec) -> ModelEntry:
    return ModelEntry(spec=spec, state="disabled")


def _build_stub_features_module(seen_urls: list[str] | None = None, seen_msgs: list[str] | None = None):
    mod = types.ModuleType("app.ml.features")
    mod.URL_FEATURE_NAMES = [f"f{i}" for i in range(14)]

    def extract_url_feature_matrix(urls: list[str]):
        if seen_urls is not None:
            seen_urls.extend(urls)
        return _FakeFeatureMatrix([[float(i) for i in range(14)] for _ in urls])

    def preprocess_message(text: str) -> str:
        if seen_msgs is not None:
            seen_msgs.append(text)
        return text.lower().strip()

    mod.extract_url_feature_matrix = extract_url_feature_matrix
    mod.preprocess_message = preprocess_message
    return mod


def _assert_score_invariants(data: dict) -> None:
    ml_signal = data["ml_signal"]
    h = data["heuristic_score"]
    ml_delta = ml_signal["ml_applied_delta"]
    floor_adj = ml_signal["floor_adjustment"]
    applied_delta = ml_signal["applied_delta"]
    assert applied_delta == ml_delta + floor_adj
    assert data["score"] == h + applied_delta
    assert data["score"] >= h
    assert 0 <= data["score"] <= 100


def _assert_no_sensitive_internals(data: dict, secrets: list[str] | None = None) -> None:
    serialized = json.dumps(data)
    for forbidden in (".skops", "metadata.json", "TreePredictor", "_CalibratedClassifier", "Traceback"):
        assert forbidden not in serialized
    for secret in secrets or []:
        assert secret not in serialized


def _attach_loaded_models(app, *, url_entry: ModelEntry, message_entry: ModelEntry) -> None:
    registry = app.state.model_registry
    registry._loaded = True
    registry._url_entry = url_entry
    registry._message_entry = message_entry


# ---------------------------------------------------------------------------
# A. ML disabled by default & import isolation
# ---------------------------------------------------------------------------


def test_default_app_is_heuristic_only_and_health_reports_disabled():
    app = create_app(Settings(app_env="test", enable_ml=False))
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "version": app.version,
            "ml_status": {
                "enabled": False,
                "url_model": "disabled",
                "message_model": "disabled",
            },
            "threat_intel_status": {
                "enabled": False,
                "provider": "disabled",
            },
        }

        res = client.post(
            "/api/analyze",
            json={"content": "https://example.org", "content_type": "url"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["analysis_mode"] == "heuristic_only"
        assert data["ml_signal"]["status"] == "disabled"
        assert data["ml_signal"]["url_model"]["status"] == "disabled"
        assert data["model_version"] is None
        _assert_score_invariants(data)


def test_ml_disabled_does_not_import_heavy_ml_or_pandas_in_fresh_subprocess():
    backend_dir = Path(__file__).resolve().parents[1]
    script = (
        "import sys; "
        "from fastapi.testclient import TestClient; "
        "from app.core.config import Settings; "
        "from app.main import create_app; "
        "app = create_app(Settings(app_env='test', enable_ml=False)); "
        "c = TestClient(app); "
        "r1 = c.get('/api/health'); "
        "r2 = c.post('/api/analyze', json={'content': 'https://example.org', 'content_type': 'url'}); "
        "r3 = c.post('/api/analyze', json={'content': 'Hello friend', 'content_type': 'message'}); "
        "assert r1.status_code == r2.status_code == r3.status_code == 200; "
        "heavy = [m for m in ('numpy', 'sklearn', 'skops', 'pandas') if m in sys.modules]; "
        "assert not heavy, f'Unexpected heavy imports: {heavy}'; "
        "print('OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(backend_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert proc.stdout.strip().endswith("OK")


# ---------------------------------------------------------------------------
# B. ML enabled: URL, message, independent availability, positive_class_index
# ---------------------------------------------------------------------------


def test_url_hybrid_inference_integration_and_no_leaks():
    seen_urls: list[str] = []
    stub_features = _build_stub_features_module(seen_urls=seen_urls)
    url_model = _FakeModel(lambda x: [[0.10, 0.90] for _ in range(x.shape[0])])

    settings = Settings(
        app_env="test",
        enable_ml=True,
        url_model_sha256=VALID_URL_SHA,
        message_model_sha256=VALID_MSG_SHA,
    )
    app = create_app(settings)
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION, positive_class_index=1),
            message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC),
        )
        health = client.get("/api/health")
        assert health.json()["ml_status"] == {
            "enabled": True,
            "url_model": "loaded",
            "message_model": "unavailable",
        }

        res = client.post(
            "/api/analyze",
            json={"content": "https://example.org/login", "content_type": "url"},
        )
        assert res.status_code == 200
        data = res.json()
        assert seen_urls == ["https://example.org/login"]
        assert data["analysis_mode"] == "hybrid_heuristic_ml"
        assert data["ml_signal"]["status"] == "evaluated"
        assert data["ml_signal"]["url_model"]["status"] == "evaluated"
        assert data["ml_signal"]["url_model"]["raw_score"] == pytest.approx(0.90)
        assert data["model_version"] == URL_VERSION
        assert 0 < data["ml_signal"]["ml_applied_delta"] <= ML_STANDALONE_CAP
        _assert_score_invariants(data)
        _assert_no_sensitive_internals(data, [VALID_URL_SHA, VALID_MSG_SHA, "missing_artifact"])


def test_message_and_embedded_url_inference_keep_scores_separate():
    seen_urls: list[str] = []
    seen_msgs: list[str] = []
    stub_features = _build_stub_features_module(seen_urls=seen_urls, seen_msgs=seen_msgs)
    msg_model = _FakeModel(lambda x: [[0.85, 0.15] for _ in x])
    url_model = _FakeModel(lambda x: [[0.04, 0.96] for _ in range(x.shape[0])])

    settings = Settings(app_env="test", enable_ml=True)
    app = create_app(settings)
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION, positive_class_index=1),
            message_entry=_make_loaded_entry(MESSAGE_MODEL_SPEC, msg_model, MSG_VERSION, positive_class_index=1),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "Check this photo https://example.org/pic", "content_type": "message"},
        )
        assert res.status_code == 200
        data = res.json()
        assert len(seen_msgs) == 1
        assert seen_urls == ["https://example.org/pic"]
        assert data["analysis_mode"] == "hybrid_heuristic_ml"
        assert data["ml_signal"]["status"] == "evaluated"
        assert data["ml_signal"]["message_model"]["raw_score"] == pytest.approx(0.15)
        assert data["ml_signal"]["embedded_url_model"]["max_raw_score"] == pytest.approx(0.96)
        assert data["ml_signal"]["embedded_url_model"]["max_raw_score"] >= EMBEDDED_URL_WARNING_THRESHOLD
        assert data["ml_signal"]["embedded_url_model"]["evaluated_url_count"] == 1
        assert data["ml_signal"]["embedded_url_model"]["skipped_url_count"] == 0
        # Embedded URL score MUST NOT contribute to message score.
        assert data["ml_signal"]["ml_applied_delta"] == 0
        assert data["score"] == data["heuristic_score"]
        assert data["ml_signal"]["embedded_url_warning"] is not None
        assert "NOT included" in data["ml_signal"]["embedded_url_warning"]
        assert data["model_version"] == f"{MSG_VERSION}+{URL_VERSION}"
        supporting_factors = [f for f in data["factors"] if f["code"] == "ml_embedded_url_supporting"]
        assert len(supporting_factors) == 1
        assert supporting_factors[0]["contribution"] == 0
        _assert_score_invariants(data)


def test_positive_class_index_zero_is_respected():
    stub_features = _build_stub_features_module()
    url_model = _FakeModel(lambda x: [[0.88, 0.12] for _ in range(x.shape[0])], classes=(1, 0))
    msg_model = _FakeModel(lambda x: [[0.88, 0.12] for _ in x], classes=(1, 0))
    url_entry = _make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION, positive_class_index=0)
    msg_entry = _make_loaded_entry(MESSAGE_MODEL_SPEC, msg_model, MSG_VERSION, positive_class_index=0)

    with patch.dict(sys.modules, {"app.ml.features": stub_features}):
        url_out = predict_url(url_entry, "https://example.org", bypassed=False)
        msg_out = predict_message(msg_entry, "hello")

    assert url_out.status == "evaluated" and url_out.raw_score == pytest.approx(0.88)
    assert msg_out.status == "evaluated" and msg_out.raw_score == pytest.approx(0.88)


# ---------------------------------------------------------------------------
# C. Failure handling, bypass precedence, malformed outputs, 5-URL limit
# ---------------------------------------------------------------------------


def test_partial_ml_when_message_loaded_and_url_unavailable():
    stub_features = _build_stub_features_module()
    msg_model = _FakeModel(lambda x: [[0.20, 0.80] for _ in x])

    app = create_app(Settings(app_env="test", enable_ml=True))
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_unavailable_entry(URL_MODEL_SPEC),
            message_entry=_make_loaded_entry(MESSAGE_MODEL_SPEC, msg_model, MSG_VERSION),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "See https://example.org/info", "content_type": "message"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["analysis_mode"] == "hybrid_partial_ml"
        assert data["ml_signal"]["status"] == "partial"
        assert data["ml_signal"]["message_model"]["status"] == "evaluated"
        assert data["ml_signal"]["embedded_url_model"]["status"] == "unavailable"
        assert data["model_version"] == MSG_VERSION
        _assert_score_invariants(data)


def test_both_models_unavailable_falls_back_to_heuristic_only():
    app = create_app(Settings(app_env="test", enable_ml=True))
    with TestClient(app) as client:
        _attach_loaded_models(
            app,
            url_entry=_make_unavailable_entry(URL_MODEL_SPEC, "missing_hash_pin"),
            message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC, "hash_mismatch"),
        )
        health = client.get("/api/health").json()
        assert health["ml_status"] == {
            "enabled": True,
            "url_model": "unavailable",
            "message_model": "unavailable",
        }
        _assert_no_sensitive_internals(health, ["missing_hash_pin", "hash_mismatch"])

        res = client.post(
            "/api/analyze",
            json={"content": "https://example.org", "content_type": "url"},
        )
        data = res.json()
        assert data["analysis_mode"] == "heuristic_only"
        assert data["ml_signal"]["status"] == "unavailable"
        assert data["ml_signal"]["url_model"]["status"] == "unavailable"
        _assert_score_invariants(data)


@pytest.mark.parametrize("url_loaded", [True, False])
def test_invalid_url_bypass_precedence_preserves_individual_model_state(url_loaded):
    stub_features = _build_stub_features_module()
    url_model = _FakeModel(lambda x: [[0.01, 0.99] for _ in range(x.shape[0])])
    entry = (
        _make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION)
        if url_loaded
        else _make_unavailable_entry(URL_MODEL_SPEC)
    )

    app = create_app(Settings(app_env="test", enable_ml=True))
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=entry,
            message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "javascript:alert(1)", "content_type": "url"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["analysis_mode"] == "heuristic_only"
        assert data["ml_signal"]["status"] == "skipped_invalid_input"
        expected_indiv = "skipped_invalid_input" if url_loaded else "unavailable"
        assert data["ml_signal"]["url_model"]["status"] == expected_indiv
        assert data["score"] >= CRITICAL_FLOORS["dangerous_scheme"]
        assert url_model.calls == []
        _assert_score_invariants(data)


def test_prediction_exception_falls_back_safely_without_leaking_error():
    stub_features = _build_stub_features_module()

    def boom(_x):
        raise RuntimeError("secret-internal-path-/opt/models/model.skops")

    url_model = _FakeModel(boom)
    app = create_app(Settings(app_env="test", enable_ml=True))
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION),
            message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "https://example.org", "content_type": "url"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["analysis_mode"] == "heuristic_only"
        assert data["ml_signal"]["status"] == "inference_error"
        assert data["ml_signal"]["url_model"]["status"] == "inference_error"
        _assert_no_sensitive_internals(data, ["secret-internal-path", "/opt/models"])
        _assert_score_invariants(data)


@pytest.mark.parametrize(
    "bad_probs",
    [
        [[0.2, float("nan")]],
        [[0.2, float("inf")]],
        [[0.2, None]],
        [[0.2, True]],
        [[0.2, 10**1000]],
        [[0.2, 1.5]],
        [[0.2]],  # missing positive index 1
        "not-a-matrix",
    ],
)
def test_malformed_model_output_returns_inference_error(bad_probs):
    stub_features = _build_stub_features_module()
    bad_model = _FakeModel(lambda _x: bad_probs)
    entry = _make_loaded_entry(URL_MODEL_SPEC, bad_model, URL_VERSION, positive_class_index=1)
    with patch.dict(sys.modules, {"app.ml.features": stub_features}):
        outcome = predict_url(entry, "https://example.org", bypassed=False)
    assert outcome.status == "inference_error"
    assert outcome.raw_score is None


def test_extract_positive_score_handles_numpy_like_scalar_item():
    class _Scalar:
        def __init__(self, val: float) -> None:
            self._val = val

        def item(self) -> float:
            return self._val

    assert _extract_positive_score([[_Scalar(0.1), _Scalar(0.9)]], 0, 1) == pytest.approx(0.9)
    assert _extract_positive_score([[_Scalar(0.1), _Scalar(0.9)]], 0, 5) is None


def test_embedded_urls_respects_five_url_limit_and_skips_invalid_links():
    seen_urls: list[str] = []
    stub_features = _build_stub_features_module(seen_urls=seen_urls)
    url_model = _FakeModel(lambda x: [[0.1, 0.2 + 0.1 * i] for i in range(x.shape[0])])
    entry = _make_loaded_entry(URL_MODEL_SPEC, url_model, URL_VERSION)

    extracted = [
        "javascript:alert(1)",
        "https://one.example.org",
        "https://two.example.org",
        "https://three.example.org",
        "https://four.example.org",
        "https://five.example.org",  # 6th overall -> truncated by MAX_EMBEDDED_URLS (5)
    ]
    with patch.dict(sys.modules, {"app.ml.features": stub_features}):
        outcome = predict_embedded_urls(entry, extracted)

    assert outcome.status == "evaluated"
    assert outcome.evaluated_url_count == 4
    assert outcome.skipped_url_count == 1
    assert seen_urls == [
        "https://one.example.org",
        "https://two.example.org",
        "https://three.example.org",
        "https://four.example.org",
    ]
    assert outcome.raw_score == pytest.approx(0.5)


def test_embedded_url_inference_error_yields_partial_when_message_evaluates():
    stub_features = _build_stub_features_module()
    msg_model = _FakeModel(lambda x: [[0.2, 0.8] for _ in x])
    bad_url_model = _FakeModel(lambda _x: (_ for _ in ()).throw(ValueError("bad feature matrix")))

    app = create_app(Settings(app_env="test", enable_ml=True))
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_loaded_entry(URL_MODEL_SPEC, bad_url_model, URL_VERSION),
            message_entry=_make_loaded_entry(MESSAGE_MODEL_SPEC, msg_model, MSG_VERSION),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "Visit https://example.org", "content_type": "message"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["analysis_mode"] == "hybrid_partial_ml"
        assert data["ml_signal"]["status"] == "partial"
        assert data["ml_signal"]["message_model"]["status"] == "evaluated"
        assert data["ml_signal"]["embedded_url_model"]["status"] == "inference_error"
        assert data["ml_signal"]["embedded_url_warning"] is None
        _assert_score_invariants(data)


def test_disabled_entries_return_disabled_from_inference_helpers():
    assert predict_url(_make_disabled_entry(URL_MODEL_SPEC), "https://example.org", bypassed=False).status == "disabled"
    assert predict_message(_make_disabled_entry(MESSAGE_MODEL_SPEC), "hello").status == "disabled"
    assert predict_embedded_urls(_make_disabled_entry(URL_MODEL_SPEC), ["https://example.org"]).status == "disabled"


# ---------------------------------------------------------------------------
# D. Critical floor preservation & privacy-safe structured logging
# ---------------------------------------------------------------------------


def test_critical_floor_is_never_suppressed_by_low_ml_score():
    stub_features = _build_stub_features_module()
    low_url_model = _FakeModel(lambda x: [[0.99, 0.01] for _ in range(x.shape[0])])

    app = create_app(Settings(app_env="test", enable_ml=True))
    with (
        patch.dict(sys.modules, {"app.ml.features": stub_features}),
        TestClient(app) as client,
    ):
        _attach_loaded_models(
            app,
            url_entry=_make_loaded_entry(URL_MODEL_SPEC, low_url_model, URL_VERSION),
            message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC),
        )
        res = client.post(
            "/api/analyze",
            json={"content": "https://evilpaypal.com/login", "content_type": "url"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["score"] >= CRITICAL_FLOORS["brand_impersonation"]
        assert data["risk_level"] == "high"
        assert data["ml_signal"]["ml_applied_delta"] == 0
        _assert_score_invariants(data)


def test_logging_includes_ml_metadata_and_never_logs_user_content():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    from app.core.logging import JsonFormatter

    handler.setFormatter(JsonFormatter())
    app = create_app(Settings(app_env="test", enable_ml=False))
    api_logger = logging.getLogger("security_assistant")
    api_logger.addHandler(handler)
    secret_url = "https://unique-canary-domain-xyz123.example/secret?token=abc999"
    try:
        with TestClient(app) as client:
            res = client.post("/api/analyze", json={"content": secret_url, "content_type": "url"})
            assert res.status_code == 200
    finally:
        api_logger.removeHandler(handler)

    logged = stream.getvalue()
    assert "unique-canary-domain-xyz123" not in logged
    assert "abc999" not in logged
    assert '"analysis_mode": "heuristic_only"' in logged
    assert '"ml_status": "disabled"' in logged


# ---------------------------------------------------------------------------
# E. FastAPI lifespan lifecycle & app-instance isolation
# ---------------------------------------------------------------------------


def test_lifespan_loads_registry_once_and_requests_do_not_reload():
    app = create_app(Settings(app_env="test", enable_ml=False))
    load_calls = 0
    original_load = app.state.model_registry.load

    def counting_load():
        nonlocal load_calls
        load_calls += 1
        return original_load()

    app.state.model_registry.load = counting_load

    with TestClient(app) as client:
        assert load_calls == 1
        client.get("/api/health")
        client.post("/api/analyze", json={"content": "https://example.org", "content_type": "url"})
        client.post("/api/analyze", json={"content": "Hello", "content_type": "message"})
        assert load_calls == 1


def test_separate_app_instances_do_not_share_mutable_registry_state():
    app_a = create_app(Settings(app_env="test", enable_ml=True))
    app_b = create_app(Settings(app_env="test", enable_ml=False))

    assert isinstance(app_a.state.model_registry, ModelRegistry)
    assert isinstance(app_b.state.model_registry, ModelRegistry)
    assert app_a.state.model_registry is not app_b.state.model_registry
    assert app_a.state.model_registry.enabled is True
    assert app_b.state.model_registry.enabled is False

    stub_url_model = _FakeModel(lambda x: [[0.1, 0.9] for _ in range(x.shape[0])])
    _attach_loaded_models(
        app_a,
        url_entry=_make_loaded_entry(URL_MODEL_SPEC, stub_url_model, URL_VERSION),
        message_entry=_make_unavailable_entry(MESSAGE_MODEL_SPEC),
    )

    with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
        assert client_a.get("/api/health").json()["ml_status"]["url_model"] == "loaded"
        assert client_b.get("/api/health").json()["ml_status"]["url_model"] == "disabled"
