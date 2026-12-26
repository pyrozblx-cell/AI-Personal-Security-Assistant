from app.ml.registry import ModelRegistry
from app.schemas import (
    AnalysisRequest,
    AnalysisResponse,
    EmbeddedUrlModelSignalResponse,
    FactorResponse,
    MlSignalResponse,
    SingleModelSignalResponse,
)
from app.services.findings import Finding
from app.services.message_analyzer import analyze_message, extract_urls
from app.services.url_analyzer import analyze_url

MEDIUM_THRESHOLD = 20
HIGH_THRESHOLD = 50


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Ensure no indicator code is counted more than once (keep highest weight)."""
    by_code: dict[str, Finding] = {}
    for finding in findings:
        existing = by_code.get(finding.code)
        if existing is None or finding.weight > existing.weight:
            by_code[finding.code] = finding
    return sorted(by_code.values(), key=lambda f: f.weight, reverse=True)


def _to_single_signal_response(sig) -> SingleModelSignalResponse | None:
    if sig is None:
        return None
    return SingleModelSignalResponse(
        status=sig.status,
        model_name=sig.model_name,
        model_version=sig.model_version,
        raw_score=sig.raw_score,
        band=sig.band,
        note=sig.note,
    )


def _to_embedded_signal_response(sig) -> EmbeddedUrlModelSignalResponse | None:
    if sig is None:
        return None
    return EmbeddedUrlModelSignalResponse(
        status=sig.status,
        model_name=sig.model_name,
        model_version=sig.model_version,
        max_raw_score=sig.max_raw_score,
        band=sig.band,
        evaluated_url_count=sig.evaluated_url_count,
        skipped_url_count=sig.skipped_url_count,
        note=sig.note,
    )


def analyze_input(
    request: AnalysisRequest,
    registry: ModelRegistry | None = None,
) -> AnalysisResponse:
    """Run deterministic heuristics and optional hybrid ML scoring."""
    # Lazy imports prevent circular import with hybrid_scorer importing thresholds/_deduplicate_findings.
    from app.services.hybrid_scorer import (
        URL_BYPASS_CODES,
        ModelOutcome,
        fuse_message_analysis,
        fuse_url_analysis,
    )
    from app.services.inference import (
        predict_embedded_urls,
        predict_message,
        predict_url,
    )

    enable_ml = bool(registry is not None and registry.enabled)

    if request.content_type == "url":
        raw_findings = analyze_url(request.content)
        url_bypassed = bool({f.code for f in raw_findings} & URL_BYPASS_CODES)
        if enable_ml and registry is not None:
            url_outcome = predict_url(registry.url_entry, request.content, bypassed=url_bypassed)
            url_available = registry.url_entry.is_loaded
        else:
            url_outcome = ModelOutcome(status="disabled")
            url_available = False

        result = fuse_url_analysis(
            raw_findings,
            enable_ml=enable_ml,
            url_outcome=url_outcome,
            url_model_available=url_available,
        )
    else:
        raw_findings = analyze_message(request.content)
        if enable_ml and registry is not None:
            extracted_urls = extract_urls(request.content)
            message_outcome = predict_message(registry.message_entry, request.content)
            embedded_url_outcome = predict_embedded_urls(registry.url_entry, extracted_urls)
        else:
            message_outcome = ModelOutcome(status="disabled")
            embedded_url_outcome = ModelOutcome(status="disabled")

        result = fuse_message_analysis(
            raw_findings,
            enable_ml=enable_ml,
            message_outcome=message_outcome,
            embedded_url_outcome=embedded_url_outcome,
        )

    return AnalysisResponse(
        risk_level=result.risk_level,
        score=result.score,
        findings=result.findings,
        disclaimer=result.disclaimer,
        analysis_mode=result.analysis_mode,
        heuristic_score=result.heuristic_score,
        ml_signal=MlSignalResponse(
            status=result.ml_signal.status,
            ml_applied_delta=result.ml_signal.ml_applied_delta,
            floor_adjustment=result.ml_signal.floor_adjustment,
            applied_delta=result.ml_signal.applied_delta,
            overlap_ratio=result.ml_signal.overlap_ratio,
            skew_guard_applied=result.ml_signal.skew_guard_applied,
            url_model=_to_single_signal_response(result.ml_signal.url_model),
            message_model=_to_single_signal_response(result.ml_signal.message_model),
            embedded_url_model=_to_embedded_signal_response(result.ml_signal.embedded_url_model),
            embedded_url_warning=result.ml_signal.embedded_url_warning,
        ),
        factors=[
            FactorResponse(
                code=f.code,
                source=f.source,
                severity=f.severity,
                weight=f.weight,
                contribution=f.contribution,
                critical_floor=f.critical_floor,
                message=f.message,
            )
            for f in result.factors
        ],
        model_version=result.model_version,
    )
