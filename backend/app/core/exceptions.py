import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.rate_limit import RateLimitExceededError

logger = logging.getLogger("security_assistant.errors")


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized exception handlers that avoid leaking internal details."""

    @app.exception_handler(RateLimitExceededError)
    async def rate_limit_handler(request: Request, exc: RateLimitExceededError) -> JSONResponse:
        req_id = _request_id(request)
        logger.warning(
            "Rate limit exceeded",
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": 429,
                "retry_after": exc.retry_after,
            },
        )
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please try again later."},
            headers={
                "Retry-After": str(exc.retry_after),
                "X-RateLimit-Limit": str(exc.limit),
                "X-RateLimit-Remaining": "0",
                "X-Request-ID": req_id,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        req_id = _request_id(request)
        # Preserve loc/msg/type for API & frontend compatibility without echoing raw user input.
        safe_errors = [
            {
                "type": err.get("type", "validation_error"),
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid input.")),
            }
            for err in exc.errors()
        ]
        logger.info(
            "Request validation failed",
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": 422,
            },
        )
        return JSONResponse(
            status_code=422,
            content={"detail": safe_errors},
            headers={"X-Request-ID": req_id},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        req_id = _request_id(request)
        detail = exc.detail if isinstance(exc.detail, str) else "Request could not be processed."
        headers = dict(exc.headers or {})
        headers["X-Request-ID"] = req_id
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": detail},
            headers=headers,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = _request_id(request)
        # Log only the error class and safe request metadata—never stack traces to clients or user bodies.
        logger.error(
            "Unhandled internal error",
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": 500,
                "error_type": type(exc).__name__,
            },
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal server error occurred.", "request_id": req_id},
            headers={"X-Request-ID": req_id},
        )
