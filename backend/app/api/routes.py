import logging

from fastapi import APIRouter, Depends, Request, Response

from app.core.config import Settings
from app.core.rate_limit import (
    RateLimitExceededError,
    SlidingWindowRateLimiter,
    get_client_identifier,
)
from app.schemas import AnalysisRequest, AnalysisResponse
from app.services.analyzer import analyze_input

logger = logging.getLogger("security_assistant.api")


def build_api_router(settings: Settings, rate_limiter: SlidingWindowRateLimiter) -> APIRouter:
    """Create the API router with per-endpoint rate limiting and privacy-safe logging."""
    router = APIRouter(prefix="/api")

    def enforce_analyze_rate_limit(request: Request, response: Response) -> None:
        client_id = get_client_identifier(request, settings.trusted_proxy_hops)
        allowed, remaining, retry_after = rate_limiter.check(client_id)
        if not allowed:
            raise RateLimitExceededError(limit=rate_limiter.max_requests, retry_after=retry_after)
        response.headers["X-RateLimit-Limit"] = str(rate_limiter.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": settings.app_version}

    @router.post(
        "/analyze",
        response_model=AnalysisResponse,
        dependencies=[Depends(enforce_analyze_rate_limit)],
    )
    def analyze(request_payload: AnalysisRequest, request: Request) -> AnalysisResponse:
        result = analyze_input(request_payload)
        # Never log raw submitted URLs or message contents.
        logger.info(
            "Analysis completed",
            extra={
                "request_id": getattr(request.state, "request_id", "unknown"),
                "content_type": request_payload.content_type,
                "content_length": len(request_payload.content),
                "risk_level": result.risk_level,
                "score": result.score,
                "findings_count": len(result.findings),
            },
        )
        return result

    return router
