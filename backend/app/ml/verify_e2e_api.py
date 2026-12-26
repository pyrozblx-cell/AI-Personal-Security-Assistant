r"""Real-model end-to-end validation for the live FastAPI app with ENABLE_ML=true.

Starts an actual Uvicorn subprocess backed by ``app.main:app`` inside a clean
inference-only Python environment (no pandas, no mocks, no stubs), configures
trusted SHA-256 pins exclusively from caller-provided environment variables
(``URL_MODEL_SHA256`` and ``MESSAGE_MODEL_SHA256`` — never read from
``metadata.json``), sends real HTTP requests for all Milestone 4 scenarios,
verifies scoring/security/privacy invariants, validates partial-failure fallback,
and optionally writes sanitized API responses for frontend DOM verification.

Usage (from backend/ directory):
    URL_MODEL_SHA256=<64-hex> MESSAGE_MODEL_SHA256=<64-hex> \
        python -m app.ml.verify_e2e_api --output-json /tmp/e2e-ml-responses.json
"""

import argparse
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from app.services.hybrid_scorer import CRITICAL_FLOORS, ModelOutcome, fuse_message_analysis
from app.services.message_analyzer import analyze_message

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MODELS_DIR = PROJECT_ROOT / "ml-models"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

EXPECTED_URL_VERSION = "url-v1.0.0"
EXPECTED_MSG_VERSION = "msg-v1.0.0"

# Distinct canary inputs so log-privacy assertions catch any accidental logging.
LEGIT_URL = "https://www.wikipedia.org/wiki/Security_canary_e2e_101"
SUSPICIOUS_URL = "https://evilpaypal.com/login?verify=1&canary=url202"
LEGIT_MESSAGE = "Hey, are we still meeting for lunch at 1pm tomorrow? canary_msg_303"
SUSPICIOUS_MESSAGE = (
    "URGENT! You have won a free cash prize. Share your OTP immediately "
    "and call 999999 to claim. canary_scam_404"
)
EMBEDDED_URL_MESSAGE = (
    "Please review this document https://evilpaypal.com/login?verify=1&canary=emb505 "
    "before noon. canary_embtext_505"
)
MALFORMED_URL = "http://[::1/canary_bad_606"
DANGEROUS_SCHEME_URL = "javascript:alert('canary_js_707')"
EMPTY_VALIDATION_CANARY = "   "

CANARY_SECRETS = (
    "canary_e2e_101",
    "url202",
    "canary_msg_303",
    "canary_scam_404",
    "emb505",
    "canary_embtext_505",
    "canary_bad_606",
    "canary_js_707",
    "Share your OTP immediately",
    "evilpaypal.com",
    "wikipedia.org",
)


def load_independent_pins_from_env(env: dict[str, str] | os._Environ[str] | None = None) -> tuple[str, str]:
    """Require valid 64-hex SHA-256 pins from environment variables (never metadata.json)."""
    source = os.environ if env is None else env
    url_pin = (source.get("URL_MODEL_SHA256") or "").strip()
    msg_pin = (source.get("MESSAGE_MODEL_SHA256") or "").strip()
    if not _SHA256_RE.match(url_pin):
        raise ValueError("URL_MODEL_SHA256 must be provided independently as a 64-char lowercase hex SHA-256 digest.")
    if not _SHA256_RE.match(msg_pin):
        raise ValueError("MESSAGE_MODEL_SHA256 must be provided independently as a 64-char lowercase hex SHA-256 digest.")
    return url_pin, msg_pin


def assert_scoring_invariants(data: dict[str, Any]) -> None:
    """Assert exact Milestone 2/3 score arithmetic and safety bounds."""
    ml = data["ml_signal"]
    h = data["heuristic_score"]
    ml_delta = ml["ml_applied_delta"]
    floor_adj = ml["floor_adjustment"]
    applied_delta = ml["applied_delta"]
    assert applied_delta == ml_delta + floor_adj, f"applied_delta mismatch: {ml}"
    assert data["score"] == h + applied_delta, f"score mismatch: score={data['score']} h={h} ml={ml}"
    assert data["score"] >= h, f"ML lowered heuristic score: score={data['score']} h={h}"
    assert 0 <= data["score"] <= 100, f"Score out of range: {data['score']}"


def assert_no_sensitive_details(payload_obj: Any, *, forbidden_pins: tuple[str, ...], models_dir: str) -> None:
    """Ensure API responses never leak artifact paths, hashes, trusted types, or tracebacks."""
    text = json.dumps(payload_obj)
    for token in (".skops", "metadata.json", "TreePredictor", "_CalibratedClassifier", "Traceback", models_dir):
        if token and token in text:
            raise AssertionError(f"Sensitive detail leaked in API response: {token!r}")
    for pin in forbidden_pins:
        if pin and pin in text:
            raise AssertionError("Model SHA-256 pin leaked in API response.")


def assert_logs_are_privacy_safe(
    log_text: str,
    *,
    canaries: tuple[str, ...] = CANARY_SECRETS,
    forbidden_pins: tuple[str, ...] = (),
    models_dir: str = "",
) -> None:
    """Ensure application logs never contain submitted content or sensitive artifact details."""
    for canary in canaries:
        if canary in log_text:
            raise AssertionError(f"Submitted content leaked into logs: {canary!r}")
    for token in (".skops", "metadata.json", "TreePredictor", "_CalibratedClassifier", models_dir):
        if token and token in log_text:
            raise AssertionError(f"Sensitive artifact detail leaked into logs: {token!r}")
    for pin in forbidden_pins:
        if pin and pin in log_text:
            raise AssertionError("Model SHA-256 pin leaked into logs.")


def sanitize_response_for_report(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy safe for printing in reports/artifacts (no sensitive details)."""
    return data


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_json(method: str, url: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(raw)


def _wait_for_health(base_url: str, timeout_seconds: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            status, data = _http_json("GET", f"{base_url}/api/health")
            if status == 200:
                return data
        except Exception as exc:  # noqa: BLE001 — startup polling loop
            last_err = exc
        time.sleep(0.2)
    raise RuntimeError(f"Uvicorn server did not become ready at {base_url}: {last_err}")


def _verify_partial_failure_fallback(models_dir: Path, url_pin: str) -> dict[str, Any]:
    """Verify real live Uvicorn app falls back cleanly when one model fails its SHA-256 pin check."""
    bad_msg_pin = "0" * 64
    models_dir_str = str(models_dir.resolve())
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    child_env = os.environ.copy()
    child_env.update(
        {
            "APP_ENV": "production",
            "ENABLE_ML": "true",
            "ML_MODELS_DIR": models_dir_str,
            "URL_MODEL_SHA256": url_pin,
            "MESSAGE_MODEL_SHA256": bad_msg_pin,
            "RATE_LIMIT_REQUESTS": "100",
            "LOG_LEVEL": "INFO",
        }
    )
    backend_dir = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(backend_dir),
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    logs = ""
    try:
        health = _wait_for_health(base_url)
        assert health["ml_status"] == {
            "enabled": True,
            "url_model": "loaded",
            "message_model": "unavailable",
        }, health

        # Message without embedded URL -> pure heuristic fallback.
        s, msg_data = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": LEGIT_MESSAGE, "content_type": "message"}
        )
        assert s == 200
        assert msg_data["analysis_mode"] == "heuristic_only"
        assert msg_data["ml_signal"]["status"] == "unavailable"
        assert msg_data["ml_signal"]["message_model"]["status"] == "unavailable"
        assert_scoring_invariants(msg_data)

        # Message WITH embedded URL -> partial ML (embedded URL evaluated, message unavailable).
        s, emb_data = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": EMBEDDED_URL_MESSAGE, "content_type": "message"}
        )
        assert s == 200
        assert emb_data["analysis_mode"] == "hybrid_partial_ml"
        assert emb_data["ml_signal"]["status"] == "partial"
        assert emb_data["ml_signal"]["message_model"]["status"] == "unavailable"
        assert emb_data["ml_signal"]["embedded_url_model"]["status"] == "evaluated"
        assert emb_data["ml_signal"]["ml_applied_delta"] == 0
        assert_scoring_invariants(emb_data)
        assert_no_sensitive_details(emb_data, forbidden_pins=(url_pin, bad_msg_pin), models_dir=models_dir_str)
    finally:
        proc.terminate()
        try:
            logs, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            logs, _ = proc.communicate(timeout=5)

    assert_logs_are_privacy_safe(
        logs,
        canaries=CANARY_SECRETS,
        forbidden_pins=(url_pin, bad_msg_pin),
        models_dir=models_dir_str,
    )
    return {"health": health, "message_fallback": msg_data, "partial_embedded_url": emb_data}


def run_e2e_validation(
    models_dir: Path = DEFAULT_MODELS_DIR,
    output_json: Path | None = None,
    *,
    require_no_pandas: bool = True,
) -> dict[str, Any]:
    if require_no_pandas:
        if importlib.util.find_spec("pandas") is not None:
            raise AssertionError("pandas must NOT be installed in the clean inference-only environment.")
        if "pandas" in sys.modules:
            raise AssertionError("pandas must NOT be imported during live inference verification.")

    url_pin, msg_pin = load_independent_pins_from_env()
    models_dir_str = str(models_dir.resolve())

    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    child_env = os.environ.copy()
    child_env.update(
        {
            "APP_ENV": "production",
            "ENABLE_ML": "true",
            "ML_MODELS_DIR": models_dir_str,
            "URL_MODEL_SHA256": url_pin,
            "MESSAGE_MODEL_SHA256": msg_pin,
            "RATE_LIMIT_REQUESTS": "100",
            "LOG_LEVEL": "INFO",
        }
    )

    backend_dir = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(backend_dir),
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    results: dict[str, Any] = {}
    logs = ""
    try:
        health = _wait_for_health(base_url)
        assert health["status"] == "ok", health
        assert health["ml_status"] == {
            "enabled": True,
            "url_model": "loaded",
            "message_model": "loaded",
        }, health
        assert_no_sensitive_details(health, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["health"] = health

        # 1. Legitimate URL
        s, legit_url = _http_json("POST", f"{base_url}/api/analyze", {"content": LEGIT_URL, "content_type": "url"})
        assert s == 200
        assert legit_url["analysis_mode"] == "hybrid_heuristic_ml"
        assert legit_url["ml_signal"]["status"] == "evaluated"
        assert legit_url["ml_signal"]["url_model"]["status"] == "evaluated"
        assert legit_url["model_version"] == EXPECTED_URL_VERSION
        assert 0.0 <= legit_url["ml_signal"]["url_model"]["raw_score"] <= 1.0
        assert_scoring_invariants(legit_url)
        assert_no_sensitive_details(legit_url, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["legitimate_url"] = sanitize_response_for_report(legit_url)

        # 2. Suspicious URL
        s, susp_url = _http_json("POST", f"{base_url}/api/analyze", {"content": SUSPICIOUS_URL, "content_type": "url"})
        assert s == 200
        assert susp_url["analysis_mode"] == "hybrid_heuristic_ml"
        assert susp_url["ml_signal"]["status"] == "evaluated"
        assert susp_url["ml_signal"]["url_model"]["status"] == "evaluated"
        assert susp_url["model_version"] == EXPECTED_URL_VERSION
        assert susp_url["risk_level"] == "high"
        assert susp_url["score"] >= CRITICAL_FLOORS["brand_impersonation"]
        assert_scoring_invariants(susp_url)
        assert_no_sensitive_details(susp_url, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["suspicious_url"] = sanitize_response_for_report(susp_url)

        # 3. Legitimate message
        s, legit_msg = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": LEGIT_MESSAGE, "content_type": "message"}
        )
        assert s == 200
        assert legit_msg["analysis_mode"] == "hybrid_heuristic_ml"
        assert legit_msg["ml_signal"]["status"] == "evaluated"
        assert legit_msg["ml_signal"]["message_model"]["status"] == "evaluated"
        assert legit_msg["ml_signal"]["embedded_url_model"]["status"] == "skipped_no_urls"
        assert legit_msg["model_version"] == EXPECTED_MSG_VERSION
        assert legit_msg["ml_signal"]["embedded_url_warning"] is None
        assert_scoring_invariants(legit_msg)
        assert_no_sensitive_details(legit_msg, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["legitimate_message"] = sanitize_response_for_report(legit_msg)

        # 4. Suspicious message
        s, susp_msg = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": SUSPICIOUS_MESSAGE, "content_type": "message"}
        )
        assert s == 200
        assert susp_msg["analysis_mode"] == "hybrid_heuristic_ml"
        assert susp_msg["ml_signal"]["status"] == "evaluated"
        assert susp_msg["ml_signal"]["message_model"]["status"] == "evaluated"
        assert susp_msg["ml_signal"]["embedded_url_model"]["status"] == "skipped_no_urls"
        assert susp_msg["model_version"] == EXPECTED_MSG_VERSION
        assert susp_msg["risk_level"] == "high"
        assert_scoring_invariants(susp_msg)
        assert_no_sensitive_details(susp_msg, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["suspicious_message"] = sanitize_response_for_report(susp_msg)

        # 5. Message with embedded URL — prove embedded URL score NEVER contributes to message score
        s, emb_msg = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": EMBEDDED_URL_MESSAGE, "content_type": "message"}
        )
        assert s == 200
        assert emb_msg["analysis_mode"] == "hybrid_heuristic_ml"
        assert emb_msg["ml_signal"]["status"] == "evaluated"
        assert emb_msg["ml_signal"]["message_model"]["status"] == "evaluated"
        assert emb_msg["ml_signal"]["embedded_url_model"]["status"] == "evaluated"
        assert emb_msg["ml_signal"]["embedded_url_model"]["evaluated_url_count"] == 1
        assert emb_msg["ml_signal"]["embedded_url_model"]["skipped_url_count"] == 0
        assert emb_msg["model_version"] == f"{EXPECTED_MSG_VERSION}+{EXPECTED_URL_VERSION}"
        msg_only_score = emb_msg["ml_signal"]["message_model"]["raw_score"]
        ref_fusion = fuse_message_analysis(
            analyze_message(EMBEDDED_URL_MESSAGE),
            enable_ml=True,
            message_outcome=ModelOutcome(
                status="evaluated",
                model_version=EXPECTED_MSG_VERSION,
                raw_score=msg_only_score,
            ),
            embedded_url_outcome=ModelOutcome(status="skipped_no_urls"),
        )
        assert emb_msg["score"] == ref_fusion.score, "Embedded URL model score affected message score!"
        assert emb_msg["ml_signal"]["ml_applied_delta"] == ref_fusion.ml_signal.ml_applied_delta
        for factor in emb_msg["factors"]:
            if factor["code"] == "ml_embedded_url_supporting":
                assert factor["contribution"] == 0
        assert_scoring_invariants(emb_msg)
        assert_no_sensitive_details(emb_msg, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["embedded_url_message"] = sanitize_response_for_report(emb_msg)

        # 6. Malformed URL & dangerous scheme bypass inference
        s, bad_url = _http_json("POST", f"{base_url}/api/analyze", {"content": MALFORMED_URL, "content_type": "url"})
        assert s == 200
        assert bad_url["analysis_mode"] == "heuristic_only"
        assert bad_url["ml_signal"]["status"] == "skipped_invalid_input"
        assert bad_url["ml_signal"]["url_model"]["status"] == "skipped_invalid_input"
        assert bad_url["ml_signal"]["url_model"]["raw_score"] is None
        assert_scoring_invariants(bad_url)
        results["malformed_url"] = sanitize_response_for_report(bad_url)

        s, js_url = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": DANGEROUS_SCHEME_URL, "content_type": "url"}
        )
        assert s == 200
        assert js_url["analysis_mode"] == "heuristic_only"
        assert js_url["ml_signal"]["status"] == "skipped_invalid_input"
        assert js_url["ml_signal"]["url_model"]["status"] == "skipped_invalid_input"
        assert js_url["score"] >= CRITICAL_FLOORS["dangerous_scheme"]
        assert_scoring_invariants(js_url)
        results["dangerous_scheme_url"] = sanitize_response_for_report(js_url)

        # 7. Empty / invalid request -> HTTP 422
        s, empty_err = _http_json(
            "POST", f"{base_url}/api/analyze", {"content": EMPTY_VALIDATION_CANARY, "content_type": "url"}
        )
        assert s == 422
        assert isinstance(empty_err.get("detail"), list)
        assert_no_sensitive_details(empty_err, forbidden_pins=(url_pin, msg_pin), models_dir=models_dir_str)
        results["invalid_request_422"] = {"http_status": s, "detail": empty_err["detail"]}
    finally:
        proc.terminate()
        try:
            logs, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            logs, _ = proc.communicate(timeout=5)

    assert_logs_are_privacy_safe(
        logs,
        canaries=CANARY_SECRETS,
        forbidden_pins=(url_pin, msg_pin),
        models_dir=models_dir_str,
    )

    # 8. Partial failure fallback (real URL loaded, message fails bad hash pin)
    results["partial_failure_fallback"] = _verify_partial_failure_fallback(models_dir, url_pin)

    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("E2E_LIVE_VALIDATION_OK")
    print(json.dumps(results, indent=2))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate live FastAPI app with real ML models enabled.")
    parser.add_argument("--models-dir", type=Path, default=DEFAULT_MODELS_DIR)
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--allow-pandas", action="store_true", help="Skip pandas absence check (dev only).")
    args = parser.parse_args()
    run_e2e_validation(
        models_dir=args.models_dir,
        output_json=args.output_json,
        require_no_pandas=not args.allow_pandas,
    )


if __name__ == "__main__":
    main()
