import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlparse

import numpy as np

from app.services.url_analyzer import (
    _EXTRACTOR,
    ALLOWED_HTTP_PORTS,
    BRAND_LEGITIMATE_SUFFIXES,
    HIGH_ABUSE_TLDS,
    URL_SHORTENERS,
)

URL_FEATURE_NAMES: tuple[str, ...] = (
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
)

_SPECIAL_CHARS = set("@?=&%_~!$#,;")
_SUSPICIOUS_KEYWORDS = frozenset(
    {
        "login", "signin", "sign-in", "verify", "account", "secure", "update",
        "bank", "wallet", "password", "confirm", "billing", "support", "auth",
        "webscr", "cmd", "recover", "suspend",
    }
)

_TEXT_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
_TEXT_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_TEXT_MONEY_RE = re.compile(r"(?:[$£€₹]\s*\d+(?:[.,]\d+)?|\b\d+(?:[.,]\d+)?\s*(?:usd|eur|gbp|inr|rs)\b)", re.IGNORECASE)
_TEXT_NUM_RE = re.compile(r"\b\d{4,}\b")
_TEXT_WS_RE = re.compile(r"\s+")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features(url: str) -> dict[str, float]:
    """Extract explainable offline lexical and structural features from a URL string.

    Note: ``is_https`` is included as a raw structural signal, never as a rule that
    assumes HTTPS implies safety.
    """
    raw = (url or "").strip()
    candidate = raw if "://" in raw else ("http://" + raw if raw else "")

    host = ""
    path = ""
    query = ""
    scheme = ""
    netloc = ""
    port: int | None = None

    if candidate:
        try:
            parsed = urlparse(candidate)
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc
            host = (parsed.hostname or "").lower().rstrip(".")
            path = parsed.path or ""
            query = parsed.query or ""
            port = parsed.port
        except ValueError:
            host = ""

    is_ip = False
    if host:
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

    subdomain = ""
    domain = ""
    suffix = ""
    registered = ""
    if host and not is_ip:
        extracted = _EXTRACTOR(host)
        subdomain = extracted.subdomain
        domain = extracted.domain.lower()
        suffix = extracted.suffix.lower()
        registered = (
            extracted.top_domain_under_public_suffix
            or (f"{domain}.{suffix}" if suffix else host)
        )

    num_subdomains = len([lbl for lbl in subdomain.split(".") if lbl]) if subdomain else 0
    url_len = len(raw)
    num_digits = sum(ch.isdigit() for ch in raw)
    lower_raw = raw.lower()

    official_suffixes = BRAND_LEGITIMATE_SUFFIXES.get(domain)
    is_official_brand = official_suffixes is not None and suffix in official_suffixes
    has_non_official_brand = False
    if not is_official_brand and host and not is_ip:
        combined = f"{subdomain}.{domain}"
        has_non_official_brand = any(brand in combined for brand in BRAND_LEGITIMATE_SUFFIXES)

    return {
        "url_length": float(url_len),
        "hostname_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_subdomains": float(num_subdomains),
        "num_dots": float(raw.count(".")),
        "num_digits": float(num_digits),
        "digit_ratio": float(num_digits / url_len) if url_len else 0.0,
        "num_hyphens": float(raw.count("-")),
        "num_slashes": float(raw.count("/")),
        "num_special_chars": float(sum(ch in _SPECIAL_CHARS for ch in raw)),
        "has_at_symbol": float("@" in netloc),
        "is_https": float(scheme == "https"),
        "is_ip_address": float(is_ip),
        "is_punycode_or_non_ascii": float(
            "xn--" in host or any(ord(ch) > 127 for ch in host)
        ),
        "is_url_shortener": float(registered in URL_SHORTENERS),
        "has_suspicious_tld": float(suffix in HIGH_ABUSE_TLDS),
        "has_unusual_port": float(port is not None and port not in ALLOWED_HTTP_PORTS),
        "num_query_params": float(len(parse_qsl(query, keep_blank_values=True))) if query else 0.0,
        "has_suspicious_keyword": float(any(kw in lower_raw for kw in _SUSPICIOUS_KEYWORDS)),
        "has_non_official_brand_token": float(has_non_official_brand),
        "hostname_entropy": float(round(_shannon_entropy(host), 6)),
    }


def extract_url_feature_matrix(urls: list[str]) -> np.ndarray:
    """Return a 2D float64 matrix ordered strictly by ``URL_FEATURE_NAMES``."""
    if not urls:
        return np.empty((0, len(URL_FEATURE_NAMES)), dtype=np.float64)
    rows = []
    for url in urls:
        feat = extract_url_features(url)
        rows.append([feat[name] for name in URL_FEATURE_NAMES])
    return np.asarray(rows, dtype=np.float64)


def preprocess_message(text: str) -> str:
    """Normalize free-form message text without leaking vocabulary across splits."""
    cleaned = (text or "").lower()
    cleaned = _TEXT_URL_RE.sub(" __url__ ", cleaned)
    cleaned = _TEXT_EMAIL_RE.sub(" __email__ ", cleaned)
    cleaned = _TEXT_MONEY_RE.sub(" __money__ ", cleaned)
    cleaned = _TEXT_NUM_RE.sub(" __num__ ", cleaned)
    cleaned = _TEXT_WS_RE.sub(" ", cleaned).strip()
    return cleaned
