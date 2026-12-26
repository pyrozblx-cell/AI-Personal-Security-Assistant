"""Module 11 v2 URL feature extractor with strict domain vs path/query separation.

Fixes key lexical flaws identified in the Module 6 shortcut audit without altering v1
``app.ml.features`` (preserving full backward compatibility for ``url-v1.0.0``):
- Separates hostname counts (digits, hyphens, entropy, length) from path/query counts.
- Tracks path underscores separately instead of treating ``_`` as a suspicious special char.
- Uses token-boundary keyword matching (prevents ``supporting``, ``author``, ``updated`` FPs).
- Adds token-level ASCII leet-speak brand impersonation signal.
- Supports excluding ``is_https`` cleanly for shortcut-free ablations.
"""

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
    DICTIONARY_BRANDS,
    HIGH_ABUSE_TLDS,
    URL_SHORTENERS,
    _ascii_leet_skeleton,
)

URL_FEATURE_NAMES_V2: tuple[str, ...] = (
    # Hostname / domain structure
    "hostname_length",
    "domain_length",
    "suffix_length",
    "num_subdomains",
    "host_num_dots",
    "host_num_digits",
    "host_digit_ratio",
    "host_num_hyphens",
    "hostname_entropy",
    "domain_entropy",
    "is_ip_address",
    "is_punycode_or_non_ascii",
    "is_url_shortener",
    "has_suspicious_tld",
    "has_unusual_port",
    "has_at_symbol",
    "has_non_official_brand_token",
    "has_leet_brand_token",
    # Path structure (separated cleanly from hostname)
    "path_length",
    "path_depth",
    "path_num_digits",
    "path_digit_ratio",
    "path_num_hyphens",
    "path_num_underscores",
    "path_entropy",
    "path_has_suspicious_keyword",
    "path_has_executable_ext",
    # Query & scheme
    "query_length",
    "num_query_params",
    "query_has_redirect_or_auth_param",
    "is_https",
)

URL_FEATURE_NAMES_V2_NO_HTTPS: tuple[str, ...] = tuple(
    name for name in URL_FEATURE_NAMES_V2 if name != "is_https"
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SUSPICIOUS_TOKENS = frozenset(
    {
        "login", "signin", "verify", "verification", "account", "secure", "security",
        "wallet", "password", "passwd", "confirm", "billing", "invoice", "auth",
        "authenticate", "webscr", "recover", "recovery", "suspend", "suspended",
        "unlock", "validate", "credential", "credentials", "reset", "otp",
    }
)
_EXECUTABLE_EXT_RE = re.compile(r"\.(?:php|asp|aspx|jsp|cgi|exe|zip|apk|scr|bat|msi)$", re.IGNORECASE)
_REDIRECT_AUTH_PARAMS = frozenset(
    {"redirect", "next", "url", "return", "token", "session", "auth", "login", "pass", "password", "email", "user"}
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features_v2(url: str) -> dict[str, float]:
    """Extract 31 domain/path-separated, token-boundary-aware lexical features offline."""
    raw = (url or "").strip()
    candidate = raw if "://" in raw else (f"http://{raw}" if raw else "")

    scheme = ""
    netloc = ""
    host = ""
    path = ""
    query = ""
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
        subdomain = extracted.subdomain.lower()
        domain = extracted.domain.lower()
        suffix = extracted.suffix.lower()
        registered = extracted.top_domain_under_public_suffix or (f"{domain}.{suffix}" if suffix else host)

    host_len = len(host)
    host_digits = sum(ch.isdigit() for ch in host)
    num_subdomains = len([lbl for lbl in subdomain.split(".") if lbl]) if subdomain else 0

    official = BRAND_LEGITIMATE_SUFFIXES.get(domain)
    is_official = official is not None and suffix in official
    has_brand_token = False
    has_leet_brand = False
    if not is_official and host and not is_ip:
        dom_tokens = {t for t in _TOKEN_SPLIT_RE.split(domain) if t}
        sub_tokens = {t for t in _TOKEN_SPLIT_RE.split(subdomain) if t}
        all_tokens = dom_tokens | sub_tokens
        leet_tokens = {_ascii_leet_skeleton(t) for t in all_tokens}
        for brand in BRAND_LEGITIMATE_SUFFIXES:
            if brand in DICTIONARY_BRANDS:
                if brand in sub_tokens or (
                    brand in dom_tokens and any(tok in _SUSPICIOUS_TOKENS for tok in all_tokens)
                ):
                    has_brand_token = True
            elif brand in domain or brand in sub_tokens:
                has_brand_token = True
            if brand in leet_tokens and brand not in all_tokens:
                has_leet_brand = True

    path_len = len(path)
    path_segments = [seg for seg in path.split("/") if seg]
    path_digits = sum(ch.isdigit() for ch in path)
    path_tokens = {t for t in _TOKEN_SPLIT_RE.split(path.lower()) if t}

    query_params = parse_qsl(query, keep_blank_values=True) if query else []
    query_keys = {k.lower() for k, _ in query_params}

    return {
        "hostname_length": float(host_len),
        "domain_length": float(len(domain)),
        "suffix_length": float(len(suffix)),
        "num_subdomains": float(num_subdomains),
        "host_num_dots": float(host.count(".")),
        "host_num_digits": float(host_digits),
        "host_digit_ratio": float(host_digits / host_len) if host_len else 0.0,
        "host_num_hyphens": float(host.count("-")),
        "hostname_entropy": float(round(_shannon_entropy(host), 6)),
        "domain_entropy": float(round(_shannon_entropy(domain), 6)),
        "is_ip_address": float(is_ip),
        "is_punycode_or_non_ascii": float("xn--" in host or any(ord(ch) > 127 for ch in host)),
        "is_url_shortener": float(registered in URL_SHORTENERS),
        "has_suspicious_tld": float(suffix in HIGH_ABUSE_TLDS),
        "has_unusual_port": float(port is not None and port not in ALLOWED_HTTP_PORTS),
        "has_at_symbol": float("@" in netloc),
        "has_non_official_brand_token": float(has_brand_token),
        "has_leet_brand_token": float(has_leet_brand),
        "path_length": float(path_len),
        "path_depth": float(len(path_segments)),
        "path_num_digits": float(path_digits),
        "path_digit_ratio": float(path_digits / path_len) if path_len else 0.0,
        "path_num_hyphens": float(path.count("-")),
        "path_num_underscores": float(path.count("_")),
        "path_entropy": float(round(_shannon_entropy(path), 6)),
        "path_has_suspicious_keyword": float(bool(path_tokens & _SUSPICIOUS_TOKENS)),
        "path_has_executable_ext": float(bool(_EXECUTABLE_EXT_RE.search(path))),
        "query_length": float(len(query)),
        "num_query_params": float(len(query_params)),
        "query_has_redirect_or_auth_param": float(bool(query_keys & _REDIRECT_AUTH_PARAMS)),
        "is_https": float(scheme == "https"),
    }


def extract_url_feature_matrix_v2(
    urls: list[str],
    feature_names: tuple[str, ...] = URL_FEATURE_NAMES_V2,
) -> np.ndarray:
    """Return a 2D float64 matrix ordered strictly by ``feature_names``."""
    if not urls:
        return np.empty((0, len(feature_names)), dtype=np.float64)
    return np.asarray(
        [[extract_url_features_v2(url)[name] for name in feature_names] for url in urls],
        dtype=np.float64,
    )
