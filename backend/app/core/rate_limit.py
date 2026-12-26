import ipaddress
import math
import threading
import time
from collections import OrderedDict, deque

from starlette.requests import Request


class RateLimitExceededError(Exception):
    """Raised when a client exceeds the configured API rate limit."""

    def __init__(self, limit: int, retry_after: int) -> None:
        super().__init__("Rate limit exceeded.")
        self.limit = limit
        self.retry_after = retry_after


class SlidingWindowRateLimiter:
    """Thread-safe, memory-bounded in-process sliding-window rate limiter.

    Note: for multi-worker or multi-replica deployments, replace or back this limiter
    with a shared atomic store (e.g. Redis).
    """

    def __init__(self, max_requests: int, window_seconds: int, max_clients: int = 10_000) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(self, key: str) -> tuple[bool, int, int]:
        """Consume one slot for ``key`` if allowed.

        Returns ``(allowed, remaining, retry_after_seconds)``.
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_clients:
                    # Evict least-recently-used client bucket to cap memory usage.
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def get_client_identifier(request: Request, trusted_proxy_hops: int = 0) -> str:
    """Extract client IP safely, honoring X-Forwarded-For only from trusted proxies."""
    fallback = request.client.host if request.client and request.client.host else "unknown"
    if trusted_proxy_hops <= 0:
        return fallback

    forwarded_for = request.headers.get("x-forwarded-for", "")
    if not forwarded_for:
        return fallback

    parts = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    if len(parts) < trusted_proxy_hops:
        return fallback

    candidate = parts[-trusted_proxy_hops]
    if _is_valid_ip(candidate):
        return candidate
    return fallback
