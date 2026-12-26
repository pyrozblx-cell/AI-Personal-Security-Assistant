import json
import logging
import re
import sys
from datetime import UTC, datetime

# Patterns for redacting accidental sensitive values before emitting logs.
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|otp|pin|passcode|token|secret|api[-_]?key|authorization|psa_session)\s*[:=]\s*[\"']?[^\s,;\"']+"), r"\1=[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_NUMBER]"),
)

# Strictly allowlisted structured fields that may be attached to log records.
_SAFE_EXTRA_FIELDS = frozenset(
    {
        "request_id",
        "method",
        "path",
        "status_code",
        "duration_ms",
        "client_ip",
        "content_type",
        "content_length",
        "risk_level",
        "score",
        "findings_count",
        "error_type",
        "retry_after",
        "analysis_mode",
        "model_version",
        "ml_status",
    }
)


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, OTPs, tokens, JWTs, API keys, and card-like numbers."""
    redacted = text
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class JsonFormatter(logging.Formatter):
    """Emit single-line structured JSON logs with automatic secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
        for key in _SAFE_EXTRA_FIELDS:
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = redact_sensitive_text(value) if isinstance(value, str) else value
        return json.dumps(payload, default=str)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure root application logging with structured JSON output."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())

    # Replace existing stream handlers only for our app logger to avoid duplicate lines.
    app_logger = logging.getLogger("security_assistant")
    app_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    app_logger.handlers.clear()
    app_logger.addHandler(handler)
    app_logger.propagate = False
