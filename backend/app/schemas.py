from typing import Literal

from pydantic import BaseModel, Field, field_validator

SubModelStatusLiteral = Literal[
    "disabled",
    "unavailable",
    "skipped_invalid_input",
    "skipped_no_urls",
    "inference_error",
    "evaluated",
]
TopLevelMlStatusLiteral = Literal[
    "disabled",
    "unavailable",
    "skipped_invalid_input",
    "inference_error",
    "partial",
    "evaluated",
]
PublicModelStateLiteral = Literal["disabled", "loaded", "unavailable"]
SignalBandLiteral = Literal["low", "moderate", "elevated"]
AnalysisModeLiteral = Literal["heuristic_only", "hybrid_partial_ml", "hybrid_heuristic_ml"]


class AnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=10000)
    content_type: Literal["url", "message"]

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Content cannot be blank.")
        return value


class FactorResponse(BaseModel):
    code: str
    source: Literal["heuristic", "ml"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: int = Field(ge=0)
    contribution: int = Field(ge=0)
    critical_floor: bool
    message: str


class SingleModelSignalResponse(BaseModel):
    status: SubModelStatusLiteral
    model_name: str
    model_version: str | None = None
    raw_score: float | None = Field(default=None, ge=0.0, le=1.0)
    band: SignalBandLiteral | None = None
    note: str


class EmbeddedUrlModelSignalResponse(BaseModel):
    status: SubModelStatusLiteral
    model_name: str
    model_version: str | None = None
    max_raw_score: float | None = Field(default=None, ge=0.0, le=1.0)
    band: SignalBandLiteral | None = None
    evaluated_url_count: int = Field(default=0, ge=0)
    skipped_url_count: int = Field(default=0, ge=0)
    note: str


class MlSignalResponse(BaseModel):
    status: TopLevelMlStatusLiteral
    ml_applied_delta: int = Field(default=0, ge=0)
    floor_adjustment: int = Field(default=0, ge=0)
    applied_delta: int = Field(default=0, ge=0)
    overlap_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    skew_guard_applied: bool = False
    url_model: SingleModelSignalResponse | None = None
    message_model: SingleModelSignalResponse | None = None
    embedded_url_model: EmbeddedUrlModelSignalResponse | None = None
    embedded_url_warning: str | None = None


class ThreatIntelResponse(BaseModel):
    source: str
    status: Literal[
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
    indicators: list[str] = Field(default_factory=list)
    reputation_score: float | None = Field(default=None, ge=0.0, le=1.0)
    domain_age_days: int | None = Field(default=None, ge=0)
    cached: bool = False
    checked_at_utc: str
    summary: str
    limitations: str


class AnalysisResponse(BaseModel):
    risk_level: Literal["low", "medium", "high"]
    score: int = Field(ge=0, le=100)
    findings: list[str]
    disclaimer: str
    analysis_mode: AnalysisModeLiteral = "heuristic_only"
    heuristic_score: int | None = Field(default=None, ge=0, le=100)
    ml_signal: MlSignalResponse | None = None
    factors: list[FactorResponse] = Field(default_factory=list)
    model_version: str | None = None
    threat_intel: ThreatIntelResponse | None = None


class MlHealthStatus(BaseModel):
    enabled: bool
    url_model: PublicModelStateLiteral
    message_model: PublicModelStateLiteral


class ThreatIntelHealthStatus(BaseModel):
    enabled: bool
    provider: str


class HealthResponse(BaseModel):
    status: str
    version: str
    ml_status: MlHealthStatus
    threat_intel_status: ThreatIntelHealthStatus | None = None


class AuthCredentialsRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=128)


class UserResponse(BaseModel):
    user_id: str
    username: str
    created_at_utc: str


class HistoryItemResponse(BaseModel):
    item_id: str
    content_type: Literal["url", "message"]
    content_sha256: str
    content_length: int
    risk_level: Literal["low", "medium", "high"]
    score: int
    analysis_mode: AnalysisModeLiteral
    findings_count: int
    created_at_utc: str
    expires_at_utc: str


class HistoryListResponse(BaseModel):
    items: list[HistoryItemResponse]
