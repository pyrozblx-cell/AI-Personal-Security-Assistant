import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.auth_routes import build_auth_router
from app.api.routes import build_api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    RequestLoggingMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.storage import AuthHistoryStore
from app.ml.registry import ModelRegistry
from app.services.threat_intel import ThreatIntelService


def resolve_frontend_dir(base_file: Path | None = None, configured_dir: str | None = None) -> Path:
    """Locate the frontend directory in local, Docker, or env-configured layouts."""
    env_dir = configured_dir if configured_dir is not None else os.getenv("FRONTEND_DIR")
    if env_dir:
        candidate = Path(env_dir).expanduser().resolve()
        if candidate.is_dir():
            return candidate
        raise RuntimeError(f"FRONTEND_DIR does not exist or is not a directory: {candidate}")

    file_path = (base_file or Path(__file__)).resolve()
    candidates = [
        file_path.parents[index] / "frontend"
        for index in (2, 1)  # Local: backend/app/main.py; Docker: /app/app/main.py
        if len(file_path.parents) > index
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate

    checked = ", ".join(str(path) for path in candidates) or "(none)"
    raise RuntimeError(f"Frontend directory not found. Checked: {checked}")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory enabling isolated configuration in tests and deployments."""
    active_settings = settings or get_settings()
    configure_logging(active_settings.log_level)

    docs_url = "/docs" if active_settings.docs_enabled else None
    redoc_url = "/redoc" if active_settings.docs_enabled else None
    openapi_url = "/openapi.json" if active_settings.docs_enabled else None

    registry = ModelRegistry(active_settings)
    threat_intel_service = ThreatIntelService(active_settings)
    auth_store: AuthHistoryStore | None = (
        AuthHistoryStore(
            active_settings.auth_db_path,
            session_ttl_seconds=active_settings.session_ttl_seconds,
            history_retention_days=active_settings.history_retention_days,
            history_max_per_user=active_settings.history_max_per_user,
        )
        if active_settings.enable_auth
        else None
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.model_registry.load()
        try:
            yield
        finally:
            if application.state.auth_store is not None:
                application.state.auth_store.close()

    application = FastAPI(
        title=active_settings.app_name,
        description="Educational baseline for suspicious URL and message analysis.",
        version=active_settings.app_version,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    application.state.model_registry = registry
    application.state.threat_intel_service = threat_intel_service
    application.state.auth_store = auth_store

    register_exception_handlers(application)

    # Middleware runs LIFO: outermost is added last.
    application.add_middleware(
        RequestSizeLimitMiddleware,
        max_body_bytes=active_settings.max_request_body_bytes,
    )
    if active_settings.allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.allowed_origins,
            allow_credentials=active_settings.allow_credentials,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )
    application.add_middleware(RequestLoggingMiddleware)
    application.add_middleware(SecurityHeadersMiddleware, settings=active_settings)

    rate_limiter = SlidingWindowRateLimiter(
        max_requests=active_settings.rate_limit_requests,
        window_seconds=active_settings.rate_limit_window_seconds,
        max_clients=active_settings.rate_limit_max_clients,
    )
    application.include_router(build_api_router(active_settings, rate_limiter))
    if auth_store is not None:
        auth_limiter = SlidingWindowRateLimiter(
            max_requests=active_settings.auth_rate_limit_requests,
            window_seconds=active_settings.rate_limit_window_seconds,
            max_clients=active_settings.rate_limit_max_clients,
        )
        application.include_router(build_auth_router(active_settings, auth_store, auth_limiter))

    frontend_dir = resolve_frontend_dir(configured_dir=active_settings.frontend_dir)
    application.mount("/static", StaticFiles(directory=frontend_dir), name="static")

    @application.get("/", include_in_schema=False)
    def home() -> FileResponse:
        return FileResponse(frontend_dir / "index.html")

    return application


FRONTEND_DIR = resolve_frontend_dir()
app = create_app()
