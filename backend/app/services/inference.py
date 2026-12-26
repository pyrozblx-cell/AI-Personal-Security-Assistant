"""Offline ML inference service backed by ``ModelRegistry``.

Responsibilities:
- Reuse the existing ``ModelRegistry`` without duplicating artifact loading.
- Reuse ``extract_url_feature_matrix()`` (exact ``URL_FEATURE_NAMES`` order) and
  ``preprocess_message()``.
- Read the positive-class score using the registry entry's validated
  ``positive_class_index`` (never assume index 1 without verification).
- Catch all prediction/feature exceptions and return ``ModelOutcome(status="inference_error")``
  so ML failures never crash the API.
- Keep URL and message inference strictly offline and independent.
"""

import logging
from typing import Any

from app.ml.registry import ModelEntry
from app.services.hybrid_scorer import URL_BYPASS_CODES, ModelOutcome, _is_valid_raw_score
from app.services.message_analyzer import MAX_EMBEDDED_URLS
from app.services.url_analyzer import analyze_url

logger = logging.getLogger("security_assistant.ml.inference")


def _extract_positive_score(probs: Any, row_index: int, pos_idx: int) -> float | None:
    """Safely extract and validate a single probability from ``predict_proba`` output."""
    try:
        row = probs[row_index]
        row_len = len(row)
    except (TypeError, IndexError):
        return None
    if not (0 <= pos_idx < row_len):
        return None
    try:
        value = row[pos_idx]
        if hasattr(value, "item") and not isinstance(value, (int, float, bool)):
            value = value.item()
    except (TypeError, ValueError):
        return None
    if not _is_valid_raw_score(value):
        return None
    return float(value)


def predict_url(entry: ModelEntry, url: str, *, bypassed: bool) -> ModelOutcome:
    """Run offline URL model inference for a single URL input."""
    if entry.state == "disabled":
        return ModelOutcome(status="disabled")
    if bypassed:
        return ModelOutcome(status="skipped_invalid_input" if entry.is_loaded else "unavailable")
    if not entry.is_loaded or entry.positive_class_index is None:
        return ModelOutcome(status="unavailable")

    try:
        from app.ml.features import extract_url_feature_matrix

        features = extract_url_feature_matrix([url])
        if features.shape[0] != 1:
            return ModelOutcome(status="inference_error")
        probs = entry.model.predict_proba(features)
        if len(probs) != 1:
            return ModelOutcome(status="inference_error")
        score = _extract_positive_score(probs, row_index=0, pos_idx=entry.positive_class_index)
    except Exception as exc:  # noqa: BLE001 — optional ML inference must never crash API requests.
        logger.warning(
            "URL ML inference failed",
            extra={"ml_status": "inference_error", "error_type": type(exc).__name__},
        )
        return ModelOutcome(status="inference_error")

    if score is None:
        logger.warning("URL ML inference produced invalid score", extra={"ml_status": "inference_error"})
        return ModelOutcome(status="inference_error")

    return ModelOutcome(
        status="evaluated",
        model_version=entry.model_version,
        raw_score=score,
    )


def predict_message(entry: ModelEntry, text: str) -> ModelOutcome:
    """Run offline message model inference for a single message text input."""
    if entry.state == "disabled":
        return ModelOutcome(status="disabled")
    if not entry.is_loaded or entry.positive_class_index is None:
        return ModelOutcome(status="unavailable")

    try:
        from app.ml.features import preprocess_message

        processed = [preprocess_message(text)]
        probs = entry.model.predict_proba(processed)
        if len(probs) != 1:
            return ModelOutcome(status="inference_error")
        score = _extract_positive_score(probs, row_index=0, pos_idx=entry.positive_class_index)
    except Exception as exc:  # noqa: BLE001 — optional ML inference must never crash API requests.
        logger.warning(
            "Message ML inference failed",
            extra={"ml_status": "inference_error", "error_type": type(exc).__name__},
        )
        return ModelOutcome(status="inference_error")

    if score is None:
        logger.warning("Message ML inference produced invalid score", extra={"ml_status": "inference_error"})
        return ModelOutcome(status="inference_error")

    return ModelOutcome(
        status="evaluated",
        model_version=entry.model_version,
        raw_score=score,
    )


def predict_embedded_urls(entry: ModelEntry, extracted_urls: list[str]) -> ModelOutcome:
    """Run offline URL model inference on up to ``MAX_EMBEDDED_URLS`` embedded links.

    Returns the maximum raw URL benchmark score strictly as separate supporting
    evidence (caller must never add it to the message risk score).
    """
    if entry.state == "disabled":
        return ModelOutcome(status="disabled")

    candidates = extracted_urls[:MAX_EMBEDDED_URLS]
    if not candidates:
        return ModelOutcome(
            status="skipped_no_urls",
            evaluated_url_count=0,
            skipped_url_count=0,
        )

    valid_urls: list[str] = []
    skipped_count = 0
    for url in candidates:
        url_codes = {f.code for f in analyze_url(url)}
        if url_codes & URL_BYPASS_CODES:
            skipped_count += 1
        else:
            valid_urls.append(url)

    if not valid_urls:
        return ModelOutcome(
            status="skipped_invalid_input",
            evaluated_url_count=0,
            skipped_url_count=skipped_count,
        )

    if not entry.is_loaded or entry.positive_class_index is None:
        return ModelOutcome(
            status="unavailable",
            evaluated_url_count=0,
            skipped_url_count=skipped_count,
        )

    try:
        from app.ml.features import extract_url_feature_matrix

        features = extract_url_feature_matrix(valid_urls)
        if features.shape[0] != len(valid_urls):
            return ModelOutcome(
                status="inference_error",
                evaluated_url_count=0,
                skipped_url_count=skipped_count,
            )
        probs = entry.model.predict_proba(features)
        if len(probs) != len(valid_urls):
            return ModelOutcome(
                status="inference_error",
                evaluated_url_count=0,
                skipped_url_count=skipped_count,
            )
        scores: list[float] = []
        for idx in range(len(valid_urls)):
            score = _extract_positive_score(probs, row_index=idx, pos_idx=entry.positive_class_index)
            if score is None:
                logger.warning(
                    "Embedded URL ML inference produced invalid score",
                    extra={"ml_status": "inference_error"},
                )
                return ModelOutcome(
                    status="inference_error",
                    evaluated_url_count=0,
                    skipped_url_count=skipped_count,
                )
            scores.append(score)
    except Exception as exc:  # noqa: BLE001 — optional ML inference must never crash API requests.
        logger.warning(
            "Embedded URL ML inference failed",
            extra={"ml_status": "inference_error", "error_type": type(exc).__name__},
        )
        return ModelOutcome(
            status="inference_error",
            evaluated_url_count=0,
            skipped_url_count=skipped_count,
        )

    return ModelOutcome(
        status="evaluated",
        model_version=entry.model_version,
        raw_score=max(scores),
        evaluated_url_count=len(valid_urls),
        skipped_url_count=skipped_count,
    )
