import logging

from fastapi import APIRouter, Depends, Request, Response

from app.api.auth_routes import resolve_optional_user
from app.core.auth import hash_content_digest
from app.core.config import Settings
from app.core.rate_limit import (
    RateLimitExceededError,
    SlidingWindowRateLimiter,
    get_client_identifier,
)
from app.schemas import (
    AnalysisRequest,
    AnalysisResponse,
    HealthResponse,
    MlHealthStatus,
    ThreatIntelHealthStatus,
    ThreatIntelResponse,
)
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

    @router.get("/health", response_model=HealthResponse)
    def health(request: Request) -> HealthResponse:
        registry = getattr(request.app.state, "model_registry", None)
        if registry is None:
            ml_status = MlHealthStatus(
                enabled=False,
                url_model="disabled",
                message_model="disabled",
            )
        else:
            raw_status = registry.public_health_status()
            ml_status = MlHealthStatus(
                enabled=bool(raw_status["enabled"]),
                url_model=raw_status["url_model"],
                message_model=raw_status["message_model"],
            )
        ti_service = getattr(request.app.state, "threat_intel_service", None)
        if ti_service is None:
            ti_status = ThreatIntelHealthStatus(enabled=False, provider="disabled")
        else:
            raw_ti = ti_service.public_health_status()
            ti_status = ThreatIntelHealthStatus(
                enabled=bool(raw_ti["enabled"]),
                provider=str(raw_ti["provider"]),
            )
        return HealthResponse(
            status="ok",
            version=settings.app_version,
            ml_status=ml_status,
            threat_intel_status=ti_status,
        )

    @router.post(
        "/analyze",
        response_model=AnalysisResponse,
        dependencies=[Depends(enforce_analyze_rate_limit)],
    )
    def analyze(request_payload: AnalysisRequest, request: Request) -> AnalysisResponse:
        registry = getattr(request.app.state, "model_registry", None)
        result = analyze_input(request_payload, registry=registry)
        ti_service = getattr(request.app.state, "threat_intel_service", None)
        if ti_service is not None and request_payload.content_type == "url" and settings.enable_threat_intel:
            ti = ti_service.analyze_url(request_payload.content)
            result = result.model_copy(
                update={
                    "threat_intel": ThreatIntelResponse(
                        source=ti.source,
                        status=ti.status,
                        indicators=ti.indicators,
                        reputation_score=ti.reputation_score,
                        domain_age_days=ti.domain_age_days,
                        cached=ti.cached,
                        checked_at_utc=ti.checked_at_utc,
                        summary=ti.summary,
                        limitations=ti.limitations,
                    )
                }
            )
        # Optionally record privacy-safe digest metadata for authenticated users only.
        auth_store = getattr(request.app.state, "auth_store", None)
        if auth_store is not None and settings.enable_history_saving:
            user = resolve_optional_user(request)
            if user is not None:
                auth_store.record_history(
                    user_id=user.user_id,
                    content_type=request_payload.content_type,
                    content_sha256=hash_content_digest(request_payload.content),
                    content_length=len(request_payload.content),
                    risk_level=result.risk_level,
                    score=result.score,
                    analysis_mode=result.analysis_mode,
                    findings_count=len(result.findings),
                )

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
                "analysis_mode": result.analysis_mode,
                "model_version": result.model_version,
                "ml_status": result.ml_signal.status if result.ml_signal else "disabled",
            },
        )
        return result

    return router
