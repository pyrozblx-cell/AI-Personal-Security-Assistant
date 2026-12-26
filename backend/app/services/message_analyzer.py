import re

from app.services.findings import Finding
from app.services.url_analyzer import analyze_url

MAX_EMBEDDED_URLS = 5
_TRAILING_PUNCT = ".,;!?)]}>\"'"

# Each tuple is (unique_code, weight, compiled_regex, explanation).
# Patterns are separated by intent and use word boundaries to eliminate substring
# false positives (e.g. "footprint" matching "otp") and duplicate scoring.
_MESSAGE_RULES: tuple[tuple[str, int, re.Pattern[str], str], ...] = (
    (
        "otp_mention",
        30,
        re.compile(
            r"\b(?:otp|one[- ]time(?: pass(?:word|code))?|verification code|"
            r"security code|2fa code|mfa code|passcode|pin code)\b",
            re.IGNORECASE,
        ),
        "The message mentions an OTP or verification code. Never share these codes.",
    ),
    (
        "credential_request",
        28,
        re.compile(
            r"\b(?:password|login credentials|account credentials|bank(?:ing)? details|"
            r"credit card|card number|cvv|ssn|social security number|routing number|"
            r"account number|secret key|seed phrase|recovery phrase)\b",
            re.IGNORECASE,
        ),
        "The message asks about or references sensitive credentials or financial information.",
    ),
    (
        "urgency_pressure",
        25,
        re.compile(
            r"\b(?:urgent(?:ly)?|urgent action|immediately|act now|right now|"
            r"within \d+ (?:minutes?|hours?|days?)|expires? (?:today|soon|in \d+)|"
            r"final notice|last warning|limited time|time[- ]sensitive)\b",
            re.IGNORECASE,
        ),
        "The message uses urgency or pressure language to push quick action.",
    ),
    (
        "account_threat",
        26,
        re.compile(
            r"\b(?:verify your account|confirm your account|"
            r"account (?:has been |is )?(?:suspended|locked|compromised|restricted|deactivated|closed)|"
            r"unusual (?:activity|sign[- ]?in|login)|unauthorized (?:access|transaction|login))\b",
            re.IGNORECASE,
        ),
        "The message claims an account threat or asks you to verify/confirm an account.",
    ),
    (
        "financial_lure",
        28,
        re.compile(
            r"\b(?:send money|wire transfer|gift cards?|crypto(?:currency)?|bitcoin|"
            r"refund pending|claim your (?:prize|reward|refund|bonus)|you (?:have )?won|"
            r"lottery|inheritance|free money|guaranteed return|double your)\b",
            re.IGNORECASE,
        ),
        "The message uses financial, prize, or payment-related lure language.",
    ),
)

_URL_EXTRACT_RE = re.compile(
    r"(?<!@)(?:"
    r"(?:https?|ftp)://[^\s<>\"'()\[\]]+"
    r"|(?:javascript|vbscript|data|file):[^\s<>\"'()]+"
    r"|\bwww\.[^\s<>\"'()\[\]]+"
    r"|\b(?:[a-z0-9\u0080-\uffff-]+\.)+"
    r"(?:com|org|net|edu|gov|io|co|uk|de|in|xyz|top|click|ly|gl|gd|me|info|biz|"
    r"app|dev|zip|mov|tk|ml|ga|cf|gq|ru|cn|cc|at|gy|example|fr|es|it|ca|au|jp|nl|br)"
    r"\b(?:/[^\s<>\"'()\[\]]*)?"
    r")",
    re.IGNORECASE,
)


def _preview_url(url: str, max_len: int = 80) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", url).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def extract_urls(text: str) -> list[str]:
    """Extract deduplicated candidate URLs from free-form message text."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_EXTRACT_RE.finditer(text):
        start = match.start()
        # Skip domain fragments belonging to email addresses (e.g. user@sub.example.org),
        # while still capturing full scheme URLs containing userinfo (https://user@host).
        token_start = start
        while token_start > 0 and not text[token_start - 1].isspace() and text[token_start - 1] not in "<>\"'()[]":
            token_start -= 1
        prefix = text[token_start:start]
        if "@" in prefix:
            continue

        candidate = match.group(0).rstrip(_TRAILING_PUNCT)
        if not candidate:
            continue
        key = candidate.lower()
        if key not in seen:
            seen.add(key)
            urls.append(candidate)
    return urls


def analyze_message(value: str) -> list[Finding]:
    """Analyze message text with word-boundary rules and embedded URL inspection."""
    findings: list[Finding] = []

    for code, weight, pattern, message in _MESSAGE_RULES:
        if pattern.search(value):
            findings.append(Finding(code=code, weight=weight, message=message))

    urls = extract_urls(value)
    if urls:
        if len(urls) > MAX_EMBEDDED_URLS:
            findings.append(
                Finding(
                    code="embedded_url_truncated",
                    weight=10,
                    message=(
                        f"The message contains {len(urls)} links; only the first "
                        f"{MAX_EMBEDDED_URLS} were inspected."
                    ),
                )
            )

        best_url_findings: dict[str, Finding] = {}
        for url in urls[:MAX_EMBEDDED_URLS]:
            preview = _preview_url(url)
            for url_finding in analyze_url(url):
                namespaced = f"embedded_url:{url_finding.code}"
                wrapped = Finding(
                    code=namespaced,
                    weight=url_finding.weight,
                    message=f"Embedded link ({preview}): {url_finding.message}",
                )
                existing = best_url_findings.get(namespaced)
                if existing is None or wrapped.weight > existing.weight:
                    best_url_findings[namespaced] = wrapped

        if best_url_findings:
            findings.extend(best_url_findings.values())
        else:
            findings.append(
                Finding(
                    code="embedded_url_present",
                    weight=10,
                    message=(
                        f"The message contains {len(urls)} link(s) with no obvious baseline "
                        "indicators. Still verify the destination independently."
                    ),
                )
            )

    return findings
