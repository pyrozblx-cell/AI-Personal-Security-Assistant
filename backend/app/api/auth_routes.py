"""Optional authentication and user-scoped analysis-history API routes.

Mounted ONLY when ``ENABLE_AUTH=true`` so the default guest experience keeps a minimal surface.
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.core.auth import (
    SESSION_COOKIE_NAME,
    generate_session_token,
    hash_password,
    hash_session_token,
    normalize_username,
    verify_dummy_password,
    verify_password,
)
from app.core.config import Settings
from app.core.rate_limit import (
    RateLimitExceededError,
    SlidingWindowRateLimiter,
    get_client_identifier,
)
from app.core.storage import AuthHistoryStore, UserRecord
from app.schemas import (
    AuthCredentialsRequest,
    HistoryItemResponse,
    HistoryListResponse,
    UserResponse,
)

logger = logging.getLogger("security_assistant.auth")


def extract_session_token(request: Request) -> str | None:
    """Read opaque session token from HttpOnly cookie or Authorization: Bearer header."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip() or None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        return token or None
    return None


def resolve_optional_user(request: Request) -> UserRecord | None:
    """Return authenticated user if a valid session exists; otherwise ``None`` (guest mode)."""
    store: AuthHistoryStore | None = getattr(request.app.state, "auth_store", None)
    if store is None:
        return None
    raw_token = extract_session_token(request)
    if not raw_token:
        return None
    return store.get_user_for_session(hash_session_token(raw_token))


def build_auth_router(
    settings: Settings,
    store: AuthHistoryStore,
    auth_rate_limiter: SlidingWindowRateLimiter,
) -> APIRouter:
    """Create auth and user-isolated history routes with strict rate limiting."""
    router = APIRouter(prefix="/api")

    def enforce_auth_rate_limit(request: Request) -> None:
        client_id = get_client_identifier(request, settings.trusted_proxy_hops)
        allowed, _, retry_after = auth_rate_limiter.check(f"auth:{client_id}")
        if not allowed:
            raise RateLimitExceededError(limit=auth_rate_limiter.max_requests, retry_after=retry_after)

    def require_user(request: Request) -> UserRecord:
        user = resolve_optional_user(request)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        return user

    def _set_session_cookie(response: Response, raw_token: str) -> None:
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=settings.session_ttl_seconds,
            path="/api",
        )

    @router.post(
        "/auth/register",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(enforce_auth_rate_limit)],
    )
    def register(payload: AuthCredentialsRequest, response: Response) -> UserResponse:
        try:
            username = normalize_username(payload.username)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None

        pw_hash = hash_password(payload.password)
        user = store.create_user(username, pw_hash)
        if user is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username is already registered.")

        raw_token, token_hash = generate_session_token()
        store.create_session(user.user_id, token_hash)
        _set_session_cookie(response, raw_token)
        logger.info("User account registered")
        return UserResponse(user_id=user.user_id, username=user.username, created_at_utc=user.created_at_utc)

    @router.post(
        "/auth/login",
        response_model=UserResponse,
        dependencies=[Depends(enforce_auth_rate_limit)],
    )
    def login(payload: AuthCredentialsRequest, response: Response) -> UserResponse:
        try:
            username = normalize_username(payload.username)
        except ValueError:
            verify_dummy_password(payload.password)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.") from None

        user = store.get_user_by_username(username)
        if user is None:
            verify_dummy_password(payload.password)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

        if not verify_password(payload.password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

        raw_token, token_hash = generate_session_token()
        store.create_session(user.user_id, token_hash)
        _set_session_cookie(response, raw_token)
        logger.info("User session created")
        return UserResponse(user_id=user.user_id, username=user.username, created_at_utc=user.created_at_utc)

    @router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(request: Request, response: Response) -> None:
        raw_token = extract_session_token(request)
        if raw_token:
            store.delete_session(hash_session_token(raw_token))
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/api")
        logger.info("User session ended")

    @router.get("/auth/me", response_model=UserResponse)
    def me(request: Request) -> UserResponse:
        user = require_user(request)
        return UserResponse(user_id=user.user_id, username=user.username, created_at_utc=user.created_at_utc)

    @router.get("/history", response_model=HistoryListResponse)
    def list_history(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> HistoryListResponse:
        user = require_user(request)
        records = store.list_history(user.user_id, limit=limit)
        return HistoryListResponse(
            items=[
                HistoryItemResponse(
                    item_id=r.item_id,
                    content_type=r.content_type,
                    content_sha256=r.content_sha256,
                    content_length=r.content_length,
                    risk_level=r.risk_level,
                    score=r.score,
                    analysis_mode=r.analysis_mode,
                    findings_count=r.findings_count,
                    created_at_utc=r.created_at_utc,
                    expires_at_utc=r.expires_at_utc,
                )
                for r in records
            ]
        )

    @router.delete("/history/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_history_item(item_id: str, request: Request) -> None:
        user = require_user(request)
        deleted = store.delete_history_item(user.user_id, item_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="History item not found.")

    @router.delete("/history", status_code=status.HTTP_204_NO_CONTENT)
    def clear_history(request: Request) -> None:
        user = require_user(request)
        store.clear_history(user.user_id)

    return router
