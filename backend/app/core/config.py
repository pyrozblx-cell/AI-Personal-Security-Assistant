import json
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized environment-driven application configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AI Personal Security Assistant"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    frontend_dir: str | None = None

    # CORS: deny cross-origin requests by default unless explicitly allowlisted.
    allowed_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)
    allow_credentials: bool = False

    # Request protection.
    max_request_body_bytes: int = Field(default=65_536, ge=1_024, le=1_048_576)

    # Rate limiting for POST /api/analyze.
    rate_limit_requests: int = Field(default=30, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    rate_limit_max_clients: int = Field(default=10_000, ge=100)
    # Number of trusted reverse proxies in front of the app (0 = ignore X-Forwarded-For).
    trusted_proxy_hops: int = Field(default=0, ge=0, le=10)

    # HTTPS transport security (enable only when deployed behind HTTPS/TLS).
    enable_hsts: bool = False
    hsts_max_age: int = Field(default=31_536_000, ge=0)

    # OpenAPI docs: defaults to enabled outside production, disabled in production.
    enable_docs: bool | None = None

    # Optional ML inference (strictly disabled by default; requires per-model SHA-256 pins).
    enable_ml: bool = False
    ml_models_dir: str | None = None
    url_model_sha256: str | None = None
    message_model_sha256: str | None = None

    # Optional threat intelligence (strictly disabled by default; works offline when local_only).
    enable_threat_intel: bool = False
    threat_intel_provider: Literal["local_only", "virustotal", "custom_json"] = "local_only"
    threat_intel_api_key: str | None = None
    threat_intel_base_url: str | None = None
    threat_intel_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15.0)
    threat_intel_cache_ttl_seconds: int = Field(default=300, ge=10, le=86_400)
    threat_intel_cache_max_entries: int = Field(default=1_000, ge=10, le=50_000)
    threat_intel_rate_limit_requests: int = Field(default=20, ge=1)

    # Optional user accounts & privacy-safe analysis history (disabled by default; guest mode intact).
    enable_auth: bool = False
    auth_db_path: str | None = None
    session_ttl_seconds: int = Field(default=3_600, ge=60, le=604_800)
    cookie_secure: bool = True
    auth_rate_limit_requests: int = Field(default=10, ge=1)
    history_retention_days: int = Field(default=30, ge=1, le=365)
    history_max_per_user: int = Field(default=200, ge=1, le=1_000)
    enable_history_saving: bool = True

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_allowed_origins(cls, value: object) -> list[str]:
        if value is None or value == "":
            return []
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("ALLOWED_ORIGINS JSON value must be a list of origins.")
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in raw.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("ALLOWED_ORIGINS must be a comma-separated string or list.")

    @model_validator(mode="after")
    def validate_cors_security(self) -> "Settings":
        if self.allow_credentials and "*" in self.allowed_origins:
            raise ValueError("CORS configuration error: wildcard origin '*' cannot be used with credentials.")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def docs_enabled(self) -> bool:
        if self.enable_docs is not None:
            return self.enable_docs
        return not self.is_production


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings loaded from environment variables."""
    return Settings()
