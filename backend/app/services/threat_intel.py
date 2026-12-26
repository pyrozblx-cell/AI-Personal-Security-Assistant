"""Safe, optional threat-intelligence service with strict separation from heuristics & ML.

Design guarantees:
- Offline-first: ``LocalThreatIntelAnalyzer`` requires zero network access or paid API keys.
- Never opens, fetches, or executes submitted URLs.
- External providers are strictly opt-in (``ENABLE_THREAT_INTEL=true``), require HTTPS endpoints,
  enforce timeouts, TTL caching (keyed by SHA-256 so raw URLs are never retained), and rate limits.
- Unavailable, timed-out, or malformed provider results NEVER claim a domain is safe.
- API keys are never exposed in responses, health output, or logs.
"""

import hashlib
import json
import logging
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from app.core.config import Settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.services.url_analyzer import (
    BRAND_LEGITIMATE_SUFFIXES,
    DICTIONARY_BRANDS,
    URL_SHORTENERS,
    _check_scheme,
    _parse_ip,
    _split_domain,
)

logger = logging.getLogger("security_assistant.threat_intel")

IntelStatus = Literal[
    "disabled",
    "local_only",
    "clean",
    "suspicious",
    "malicious",
    "unavailable",
    "timeout",
    "error",
    "rate_limited",
    "skipped_invalid_input",
]

_HIGH_ENTROPY_THRESHOLD = 3.85
_SHORT_ENTROPY_MIN_LEN = 12


@dataclass(frozen=True)
class IntelResult:
    source: str
    status: IntelStatus
    indicators: list[str] = field(default_factory=list)
    reputation_score: float | None = None
    domain_age_days: int | None = None
    cached: bool = False
    checked_at_utc: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    summary: str = ""
    limitations: str = (
        "Threat intelligence supplements heuristics and ML; unavailable or clean results "
        "do NOT prove a domain is safe."
    )


class ThreatIntelProvider(Protocol):
    name: str

    def lookup_domain(self, registered_domain: str) -> IntelResult: ...


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance for typosquatting checks."""
    len_a, len_b = len(a), len(b)
    if abs(len_a - len_b) > 2:
        return 3
    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j
    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[len_a][len_b]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _safe_extract_domain(url_or_text: str) -> str | None:
    """Extract normalized registered domain strictly offline without fetching."""
    raw = (url_or_text or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    candidate, scheme_findings = _check_scheme(raw)
    if candidate is None or scheme_findings:
        return None
    try:
        parsed = urllib.parse.urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not host:
        return None
    is_ip, _, _ = _parse_ip(host)
    if is_ip:
        return None
    _, _, _, registered = _split_domain(host)
    return registered or None


def detect_local_intel_indicators(registered_domain: str) -> list[str]:
    """Identify local threat-intel domain patterns: typosquatting, entropy, and shorteners."""
    indicators: list[str] = []
    if not registered_domain:
        return indicators

    _, domain, suffix, canonical = _split_domain(registered_domain)
    lower_dom = domain.lower()
    lower_suffix = suffix.lower()

    if canonical in URL_SHORTENERS:
        indicators.append(
            f"Known URL shortener ({canonical}); final destination cannot be verified offline."
        )

    official = BRAND_LEGITIMATE_SUFFIXES.get(lower_dom)
    is_official = official is not None and lower_suffix in official

    if not is_official:
        for brand in BRAND_LEGITIMATE_SUFFIXES:
            if lower_dom == brand:
                continue
            # Avoid noisy edit-distance alerts on short dictionary words (e.g. maple vs apple).
            if brand in DICTIONARY_BRANDS:
                continue
            dist = _damerau_levenshtein(lower_dom, brand)
            if 1 <= dist <= (1 if len(brand) <= 6 else 2):
                indicators.append(
                    f"Possible typosquatting domain: '{canonical}' is edit-distance {dist} from '{brand}'."
                )
                break

    if len(lower_dom) >= _SHORT_ENTROPY_MIN_LEN and _shannon_entropy(lower_dom) >= _HIGH_ENTROPY_THRESHOLD:
        indicators.append(
            "Domain label has unusually high character entropy (possible algorithmically generated domain)."
        )

    if lower_dom.count("-") >= 3:
        indicators.append(
            "Domain label contains many hyphens (commonly seen in deceptive lure domains)."
        )

    return indicators


class ThreatIntelCache:
    """Thread-safe bounded TTL cache keyed strictly by SHA-256 digests of domains."""

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 1_000) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, IntelResult]] = OrderedDict()

    @staticmethod
    def _hash_key(domain: str) -> str:
        return hashlib.sha256(domain.lower().encode("utf-8")).hexdigest()

    def get(self, domain: str) -> IntelResult | None:
        key = self._hash_key(domain)
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                return None
            expires_at, result = item
            if now >= expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return IntelResult(
                source=result.source,
                status=result.status,
                indicators=list(result.indicators),
                reputation_score=result.reputation_score,
                domain_age_days=result.domain_age_days,
                cached=True,
                checked_at_utc=result.checked_at_utc,
                summary=result.summary,
                limitations=result.limitations,
            )

    def put(self, domain: str, result: IntelResult) -> None:
        key = self._hash_key(domain)
        with self._lock:
            self._store[key] = (time.monotonic() + self._ttl, result)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)


class VirusTotalDomainProvider:
    """Optional HTTPS-only adapter for VirusTotal v3 domain reputation API."""

    name = "virustotal"

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://www.virustotal.com/api/v3",
        timeout_seconds: float = 3.0,
    ) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("Threat intelligence provider URL must use HTTPS.")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds

    def lookup_domain(self, registered_domain: str) -> IntelResult:
        encoded = urllib.parse.quote(registered_domain, safe="")
        endpoint = f"{self._base_url}/domains/{encoded}"
        req = urllib.request.Request(
            endpoint,
            headers={"x-apikey": self._api_key, "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read(65_536).decode("utf-8", errors="replace")
        except TimeoutError:
            return IntelResult(
                source=self.name,
                status="timeout",
                summary="External reputation lookup timed out; domain safety is unknown.",
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return IntelResult(
                    source=self.name,
                    status="rate_limited",
                    summary="External provider rate limit reached; domain safety is unknown.",
                )
            return IntelResult(
                source=self.name,
                status="unavailable",
                summary=f"External reputation lookup returned HTTP {exc.code}; domain safety is unknown.",
            )
        except (urllib.error.URLError, OSError):
            return IntelResult(
                source=self.name,
                status="unavailable",
                summary="External reputation service is unreachable; domain safety is unknown.",
            )

        try:
            payload = json.loads(raw)
            attrs = payload["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
            if not isinstance(stats, dict):
                raise TypeError("last_analysis_stats must be an object")
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return IntelResult(
                source=self.name,
                status="error",
                summary="External provider returned a malformed response; domain safety is unknown.",
            )

        total = max(1, malicious + suspicious + harmless)
        rep_score = round(min(1.0, (malicious + 0.5 * suspicious) / total), 4)
        age_days: int | None = None
        creation_ts = attrs.get("creation_date")
        if isinstance(creation_ts, (int, float)) and creation_ts > 0:
            age_days = max(0, int((time.time() - creation_ts) // 86_400))

        if malicious >= 2:
            status: IntelStatus = "malicious"
            summary = f"External provider flagged this domain ({malicious} malicious, {suspicious} suspicious)."
        elif malicious == 1 or suspicious >= 1:
            status = "suspicious"
            summary = f"External provider reported suspicious signals ({malicious} malicious, {suspicious} suspicious)."
        else:
            status = "clean"
            summary = "No engines flagged this domain at check time; this does not prove it is safe."

        return IntelResult(
            source=self.name,
            status=status,
            reputation_score=rep_score,
            domain_age_days=age_days,
            summary=summary,
        )


class CustomJsonIntelProvider:
    """Optional HTTPS-only adapter for a self-hosted JSON domain reputation service."""

    name = "custom_json"

    def __init__(self, base_url: str, *, api_key: str | None = None, timeout_seconds: float = 3.0) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("Threat intelligence provider URL must use HTTPS.")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout_seconds

    def lookup_domain(self, registered_domain: str) -> IntelResult:
        query = urllib.parse.urlencode({"domain": registered_domain})
        endpoint = f"{self._base_url}?{query}"
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        req = urllib.request.Request(endpoint, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read(32_768).decode("utf-8", errors="replace")
        except TimeoutError:
            return IntelResult(
                source=self.name,
                status="timeout",
                summary="External reputation lookup timed out; domain safety is unknown.",
            )
        except urllib.error.HTTPError as exc:
            st: IntelStatus = "rate_limited" if exc.code == 429 else "unavailable"
            return IntelResult(
                source=self.name,
                status=st,
                summary=f"External reputation lookup returned HTTP {exc.code}; domain safety is unknown.",
            )
        except (urllib.error.URLError, OSError):
            return IntelResult(
                source=self.name,
                status="unavailable",
                summary="External reputation service is unreachable; domain safety is unknown.",
            )

        try:
            payload: dict[str, Any] = json.loads(raw)
            if not isinstance(payload, dict):
                raise TypeError("Expected JSON object")
            raw_status = str(payload.get("status", "")).lower()
            if raw_status not in {"clean", "suspicious", "malicious", "unknown"}:
                raise ValueError(f"Unsupported status: {raw_status}")
            mapped: IntelStatus = "unavailable" if raw_status == "unknown" else raw_status  # type: ignore[assignment]
            raw_score = payload.get("reputation_score")
            score: float | None = None
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool) and 0.0 <= raw_score <= 1.0:
                score = round(float(raw_score), 4)
            age_raw = payload.get("domain_age_days")
            age = int(age_raw) if isinstance(age_raw, int) and not isinstance(age_raw, bool) and age_raw >= 0 else None
        except (json.JSONDecodeError, TypeError, ValueError):
            return IntelResult(
                source=self.name,
                status="error",
                summary="External provider returned a malformed response; domain safety is unknown.",
            )

        return IntelResult(
            source=self.name,
            status=mapped,
            reputation_score=score,
            domain_age_days=age,
            summary=f"Custom threat-intel status: {mapped} (supplemental only).",
        )


class ThreatIntelService:
    """Coordinates offline domain indicators and optional cached external reputation lookups."""

    def __init__(self, settings: Settings, provider: ThreatIntelProvider | None = None) -> None:
        self._settings = settings
        self._enabled = bool(settings.enable_threat_intel)
        self._provider_name = settings.threat_intel_provider
        self._cache = ThreatIntelCache(
            ttl_seconds=settings.threat_intel_cache_ttl_seconds,
            max_entries=settings.threat_intel_cache_max_entries,
        )
        self._limiter = SlidingWindowRateLimiter(
            max_requests=settings.threat_intel_rate_limit_requests,
            window_seconds=60,
            max_clients=100,
        )
        self._provider = provider if provider is not None else self._build_provider(settings)

    @staticmethod
    def _build_provider(settings: Settings) -> ThreatIntelProvider | None:
        if not settings.enable_threat_intel or settings.threat_intel_provider == "local_only":
            return None
        if settings.threat_intel_provider == "virustotal":
            if not settings.threat_intel_api_key:
                logger.warning("Threat intel provider 'virustotal' skipped: missing API key")
                return None
            return VirusTotalDomainProvider(
                api_key=settings.threat_intel_api_key,
                base_url=settings.threat_intel_base_url or "https://www.virustotal.com/api/v3",
                timeout_seconds=settings.threat_intel_timeout_seconds,
            )
        if settings.threat_intel_provider == "custom_json":
            if not settings.threat_intel_base_url:
                logger.warning("Threat intel provider 'custom_json' skipped: missing HTTPS base URL")
                return None
            return CustomJsonIntelProvider(
                base_url=settings.threat_intel_base_url,
                api_key=settings.threat_intel_api_key,
                timeout_seconds=settings.threat_intel_timeout_seconds,
            )
        return None

    def public_health_status(self) -> dict[str, object]:
        """Return safe public metadata (never exposes API keys or provider URLs)."""
        return {
            "enabled": self._enabled,
            "provider": self._provider.name if (self._enabled and self._provider is not None) else (
                "local_only" if self._enabled else "disabled"
            ),
        }

    def analyze_url(self, url: str) -> IntelResult:
        """Analyze a URL's registered domain using offline patterns + optional external provider."""
        if not self._enabled:
            return IntelResult(
                source="disabled",
                status="disabled",
                summary="Threat intelligence checks are disabled (ENABLE_THREAT_INTEL=false).",
            )

        domain = _safe_extract_domain(url)
        if domain is None:
            return IntelResult(
                source="local",
                status="skipped_invalid_input",
                summary="Skipped threat-intelligence lookup for invalid, non-HTTP, or literal-IP input.",
            )

        local_indicators = detect_local_intel_indicators(domain)

        # Offline-only mode (no external network calls).
        if self._provider is None:
            st: IntelStatus = "suspicious" if local_indicators else "local_only"
            summary = (
                f"Local domain intelligence detected {len(local_indicators)} indicator(s)."
                if local_indicators
                else "No local typosquatting or entropy indicators found; external reputation was not queried."
            )
            return IntelResult(
                source="local",
                status=st,
                indicators=local_indicators,
                summary=summary,
            )

        # Check SHA-256-keyed cache first.
        cached = self._cache.get(domain)
        if cached is not None:
            merged = list(dict.fromkeys(local_indicators + cached.indicators))
            return IntelResult(
                source=cached.source,
                status=cached.status,
                indicators=merged,
                reputation_score=cached.reputation_score,
                domain_age_days=cached.domain_age_days,
                cached=True,
                checked_at_utc=cached.checked_at_utc,
                summary=cached.summary,
                limitations=cached.limitations,
            )

        # Rate-limit external provider calls globally.
        allowed, _, _ = self._limiter.check("threat_intel_provider")
        if not allowed:
            return IntelResult(
                source=self._provider.name,
                status="rate_limited",
                indicators=local_indicators,
                summary="External threat-intelligence rate limit reached; domain safety is unknown.",
            )

        try:
            ext = self._provider.lookup_domain(domain)
        except Exception as exc:  # noqa: BLE001 — optional external intel must never crash API requests.
            logger.warning(
                "External threat-intelligence lookup failed",
                extra={"error_type": type(exc).__name__},
            )
            return IntelResult(
                source=self._provider.name,
                status="error",
                indicators=local_indicators,
                summary="External reputation lookup failed; domain safety is unknown.",
            )

        # Cache valid responses (and briefly skip caching transient errors).
        if ext.status in {"clean", "suspicious", "malicious"}:
            self._cache.put(domain, ext)

        return IntelResult(
            source=ext.source,
            status=ext.status,
            indicators=list(dict.fromkeys(local_indicators + ext.indicators)),
            reputation_score=ext.reputation_score,
            domain_age_days=ext.domain_age_days,
            cached=False,
            checked_at_utc=ext.checked_at_utc,
            summary=ext.summary,
            limitations=ext.limitations,
        )
