from typing import Literal

from pydantic import BaseModel, Field, field_validator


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


class AnalysisResponse(BaseModel):
    risk_level: Literal["low", "medium", "high"]
    score: int = Field(ge=0, le=100)
    findings: list[str]
    disclaimer: str
