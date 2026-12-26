"""Bounded, explainable hybrid risk scoring combining deterministic heuristics with ML signals.

Note: Milestone 2 implements this module standalone. Wiring into ``analyzer.py``,
``schemas.py``, API routes, and frontend belongs to Milestone 3.
"""

import math
from dataclasses import dataclass
from typing import Literal

from app.services.analyzer import HIGH_THRESHOLD, MEDIUM_THRESHOLD, _deduplicate_findings
from app.services.findings import Finding

# Approved Stage 2 fusion constants (do not modify without documented recalibration).
ML_DEAD_ZONE = 0.35
ML_MODERATE_UPPER = 0.70
ML_STANDALONE_CAP = 48
OVERLAP_DISCOUNT_WEIGHT = 0.70
HTTP_ONLY_ML_CAP = 8
EMBEDDED_URL_WARNING_THRESHOLD = 0.70

URL_BYPASS_CODES = frozenset(
    {"dangerous_scheme", "unsupported_scheme", "malformed_url", "missing_host"}
)

OVERLAP_URL_CODES = frozenset(
    {
        "non_https",
        "ip_address_host",
        "punycode_host",
        "non_ascii_host",
        "url_shortener",
        "suspicious_tld",
        "unusual_port",
        "many_subdomains",
        "long_hostname",
        "userinfo_in_url",
        "brand_impersonation",
    }
)

# Strictly message-text cues visible to TF-IDF; embedded_url:* codes are intentionally
# excluded because preprocess_message() masks URLs to __url__.
OVERLAP_MSG_CODES = frozenset(
    {
        "otp_mention",
        "credential_request",
        "urgency_pressure",
        "account_threat",
        "financial_lure",
    }
)

INFO_CODES = frozenset({"embedded_url_present", "embedded_url_truncated"})

CRITICAL_FLOORS: dict[str, int] = {
    "dangerous_scheme": 80,
    "deceptive_userinfo": 70,
    "unicode_homograph": 65,
    "brand_impersonation": 55,
}

URL_MODEL_NAME = "phishing_url_classifier"
MESSAGE_MODEL_NAME = "scam_message_classifier"

HYBRID_DISCLAIMER = (
    "This result combines rule-based heuristics with an offline-trained statistical "
    "pattern model. The risk score is a heuristic/model indicator, NOT a real-world "
    "probability of fraud. A low score does not prove content is safe; a high score "
    "does not prove fraud."
)

HEURISTIC_ONLY_DISCLAIMER = (
    "This is a rule-based baseline, not a definitive verdict. The risk score is NOT "
    "a probability of fraud. A low score does not prove content is safe; a high score "
    "does not prove fraud."
)

RiskLevel = Literal["low", "medium", "high"]
AnalysisMode = Literal["heuristic_only", "hybrid_partial_ml", "hybrid_heuristic_ml"]
SubModelStatus = Literal[
    "disabled",
    "unavailable",
    "skipped_invalid_input",
    "skipped_no_urls",
    "inference_error",
    "evaluated",
]
TopLevelMlStatus = Literal[
    "disabled",
    "unavailable",
    "skipped_invalid_input",
    "inference_error",
    "partial",
    "evaluated",
]
SignalBand = Literal["low", "moderate", "elevated"]
FactorSource = Literal["heuristic", "ml"]
FactorSeverity = Literal["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class ModelOutcome:
    """Normalized output of a single model invocation (or skip/failure state)."""

    status: SubModelStatus
    model_version: str | None = None
    raw_score: float | None = None
    evaluated_url_count: int = 0
    skipped_url_count: int = 0


@dataclass(frozen=True)
class Factor:
    code: str
    source: FactorSource
    severity: FactorSeverity
    weight: int
    contribution: int
    critical_floor: bool
    message: str


@dataclass(frozen=True)
class SingleModelSignal:
    status: SubModelStatus
    model_name: str
    model_version: str | None
    raw_score: float | None
    band: SignalBand | None
    note: str


@dataclass(frozen=True)
class EmbeddedUrlModelSignal:
    status: SubModelStatus
    model_name: str
    model_version: str | None
    max_raw_score: float | None
    band: SignalBand | None
    evaluated_url_count: int
    skipped_url_count: int
    note: str


@dataclass(frozen=True)
class MlSignal:
    status: TopLevelMlStatus
    ml_applied_delta: int
    floor_adjustment: int
    applied_delta: int
    overlap_ratio: float | None
    skew_guard_applied: bool
    url_model: SingleModelSignal | None
    message_model: SingleModelSignal | None
    embedded_url_model: EmbeddedUrlModelSignal | None
    embedded_url_warning: str | None


@dataclass(frozen=True)
class HybridResult:
    risk_level: RiskLevel
    score: int
    heuristic_score: int
    analysis_mode: AnalysisMode
    findings: list[str]
    disclaimer: str
    ml_signal: MlSignal
    factors: list[Factor]
    model_version: str | None


def _base_code(code: str) -> str:
    return code.removeprefix("embedded_url:")


def critical_floor_for(code: str) -> int:
    return CRITICAL_FLOORS.get(_base_code(code), 0)


def _score_to_risk_level(score: int) -> RiskLevel:
    if score >= HIGH_THRESHOLD:
        return "high"
    if score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"


def _is_valid_raw_score(score: object) -> bool:
    """Return True iff ``score`` is a finite real numeric value in ``[0.0, 1.0]``."""
    if score is None or isinstance(score, bool) or not isinstance(score, (int, float)):
        return False
    # Check bounds before converting/calling math.isfinite() so huge ints (e.g. 10**1000)
    # never raise OverflowError.
    try:
        if not (0.0 <= score <= 1.0):
            return False
        return math.isfinite(float(score))
    except (OverflowError, TypeError, ValueError):
        return False


def _normalize_outcome(outcome: ModelOutcome) -> ModelOutcome:
    """Downgrade inconsistent 'evaluated' outcomes missing a valid finite [0, 1] score."""
    if outcome.status != "evaluated":
        return outcome
    if not _is_valid_raw_score(outcome.raw_score):
        return ModelOutcome(
            status="inference_error",
            model_version=None,
            raw_score=None,
            evaluated_url_count=outcome.evaluated_url_count,
            skipped_url_count=outcome.skipped_url_count,
        )
    return outcome


def _band_for_score(raw_score: float) -> SignalBand:
    if raw_score < ML_DEAD_ZONE:
        return "low"
    if raw_score < ML_MODERATE_UPPER:
        return "moderate"
    return "elevated"


def _heuristic_severity(finding: Finding) -> FactorSeverity:
    if critical_floor_for(finding.code) > 0:
        return "critical"
    if finding.code in INFO_CODES:
        return "info"
    if finding.weight >= 45:
        return "high"
    if finding.weight >= 20:
        return "medium"
    return "low"


def _ml_severity(band: SignalBand) -> FactorSeverity:
    if band == "elevated":
        return "high"
    if band == "moderate":
        return "medium"
    return "low"


def _effective_ml_score(raw_score: float) -> int:
    """Map raw model output ``[0, 1]`` into bounded standalone score ``[0, 48]``."""
    if raw_score < ML_DEAD_ZONE:
        return 0
    return round(ML_STANDALONE_CAP * (raw_score - ML_DEAD_ZONE) / (1.0 - ML_DEAD_ZONE))


def _compute_fusion(
    deduped: list[Finding],
    raw_score: float | None,
    *,
    is_url: bool,
) -> tuple[int, int, int, int, int, float | None, bool, int]:
    """Execute the exact approved fusion equations.

    Returns ``(h_score, m_eff, ml_applied_delta, floor_adjustment, applied_delta,
    overlap_ratio, skew_guard_applied, s_final)``.
    """
    h_score = min(100, sum(f.weight for f in deduped))
    s_floor = max((critical_floor_for(f.code) for f in deduped), default=0)

    if raw_score is None:
        s_raw = h_score
        ml_applied_delta = 0
        s_final = max(s_floor, s_raw)
        floor_adjustment = s_final - s_raw
        applied_delta = ml_applied_delta + floor_adjustment
        return h_score, 0, ml_applied_delta, floor_adjustment, applied_delta, None, False, s_final

    overlap_codes = OVERLAP_URL_CODES if is_url else OVERLAP_MSG_CODES
    if h_score == 0:
        overlap_ratio = 0.0
    else:
        overlap_weight = sum(f.weight for f in deduped if f.code in overlap_codes)
        overlap_ratio = min(1.0, overlap_weight / h_score)

    m_eff = _effective_ml_score(raw_score)
    lam = 1.0 - OVERLAP_DISCOUNT_WEIGHT * overlap_ratio
    delta_0 = round(lam * m_eff)

    finding_codes = {f.code for f in deduped}
    skew_guard_applied = False
    if is_url and finding_codes == {"non_https"}:
        delta_1 = min(delta_0, HTTP_ONLY_ML_CAP)
        skew_guard_applied = delta_0 > HTTP_ONLY_ML_CAP
    elif all(f.code in INFO_CODES for f in deduped):
        delta_1 = min(delta_0, max(0, ML_STANDALONE_CAP - h_score))
    else:
        delta_1 = delta_0

    delta_guarded = max(0, delta_1)
    s_raw = min(100, h_score + delta_guarded)
    ml_applied_delta = s_raw - h_score
    s_final = max(s_floor, s_raw)
    floor_adjustment = s_final - s_raw
    applied_delta = ml_applied_delta + floor_adjustment

    return (
        h_score,
        m_eff,
        ml_applied_delta,
        floor_adjustment,
        applied_delta,
        round(overlap_ratio, 3),
        skew_guard_applied,
        s_final,
    )


def _heuristic_factors(deduped: list[Finding]) -> list[Factor]:
    return [
        Factor(
            code=f.code,
            source="heuristic",
            severity=_heuristic_severity(f),
            weight=f.weight,
            contribution=f.weight,
            critical_floor=critical_floor_for(f.code) > 0,
            message=f.message,
        )
        for f in deduped
    ]


def _single_model_note(status: SubModelStatus, dataset_label: str) -> str:
    if status == "disabled":
        return "ML inference is disabled (ENABLE_ML=false)."
    if status == "unavailable":
        return "Model is unavailable; analyzed by deterministic heuristics only."
    if status == "skipped_invalid_input":
        return "Input was bypassed before ML inference due to invalid or dangerous URL scheme/format."
    if status == "inference_error":
        return "ML inference encountered an error; fell back to deterministic heuristics."
    return f"Reflects similarity to {dataset_label} benchmark patterns, not a real-world probability of fraud."


def _embedded_url_note(status: SubModelStatus) -> str:
    if status == "disabled":
        return "ML inference is disabled (ENABLE_ML=false)."
    if status == "unavailable":
        return "Embedded URL model is unavailable; URLs were analyzed by deterministic heuristics only."
    if status == "skipped_no_urls":
        return "No embedded URLs were found in this message."
    if status == "skipped_invalid_input":
        return "All embedded URLs were bypassed before ML inference due to invalid or dangerous scheme/format."
    if status == "inference_error":
        return "Embedded URL ML inference encountered an error; URLs used deterministic heuristics only."
    return (
        "Separate supporting signal only; excluded from message score because message "
        "and URL models are calibrated on different datasets."
    )


def fuse_url_analysis(
    raw_findings: list[Finding],
    *,
    enable_ml: bool,
    url_outcome: ModelOutcome,
    url_model_available: bool,
) -> HybridResult:
    """Combine deterministic URL findings with an optional URL model outcome."""
    deduped = _deduplicate_findings(raw_findings)
    codes = {f.code for f in deduped}
    url_bypassed = bool(codes & URL_BYPASS_CODES)

    # Determine status strictly following approved URL precedence.
    if not enable_ml:
        indiv_status: SubModelStatus = "disabled"
        top_status: TopLevelMlStatus = "disabled"
        analysis_mode: AnalysisMode = "heuristic_only"
        eval_score: float | None = None
        version: str | None = None
    elif url_bypassed:
        # Invalid URL detection runs BEFORE consulting model availability.
        top_status = "skipped_invalid_input"
        analysis_mode = "heuristic_only"
        eval_score = None
        version = None
        indiv_status = "skipped_invalid_input" if url_model_available else "unavailable"
    else:
        normalized_url = _normalize_outcome(url_outcome)
        indiv_status = normalized_url.status
        top_status = (
            normalized_url.status
            if normalized_url.status in {"evaluated", "inference_error", "unavailable"}
            else "unavailable"
        )
        if indiv_status == "evaluated" and normalized_url.raw_score is not None:
            analysis_mode = "hybrid_heuristic_ml"
            eval_score = float(normalized_url.raw_score)
            version = normalized_url.model_version
        else:
            analysis_mode = "heuristic_only"
            eval_score = None
            version = None

    (
        h_score,
        m_eff,
        ml_applied_delta,
        floor_adjustment,
        applied_delta,
        overlap_ratio,
        skew_guard_applied,
        s_final,
    ) = _compute_fusion(deduped, eval_score, is_url=True)

    band = _band_for_score(eval_score) if eval_score is not None else None
    note = _single_model_note(indiv_status, "UCI PhiUSIIL")
    if url_bypassed and enable_ml and not url_model_available:
        note = "Model was unavailable; input was also bypassed due to invalid/dangerous URL scheme or format."

    url_signal = SingleModelSignal(
        status=indiv_status,
        model_name=URL_MODEL_NAME,
        model_version=version,
        raw_score=round(eval_score, 6) if eval_score is not None else None,
        band=band,
        note=note,
    )

    factors = _heuristic_factors(deduped)
    messages = [f.message for f in deduped] if deduped else ["No indicators were found by the current baseline rules."]

    if eval_score is not None and band is not None and ml_applied_delta > 0:
        ml_msg = (
            f"URL pattern classifier reported a {band} similarity signal to phishing URLs "
            f"in benchmark training data (model score: {round(eval_score * 100)}/100; "
            f"corroborating bonus: +{ml_applied_delta}"
            f"{', HTTP-only skew guard applied' if skew_guard_applied else ' after overlap discounting'})."
        )
        messages.append(ml_msg)
        factors.append(
            Factor(
                code="ml_url_pattern",
                source="ml",
                severity=_ml_severity(band),
                weight=m_eff,
                contribution=ml_applied_delta,
                critical_floor=False,
                message=ml_msg,
            )
        )

    if floor_adjustment > 0:
        floor_msg = (
            f"Critical safety floor adjustment (+{floor_adjustment}) to enforce minimum "
            "severity — not an ML contribution."
        )
        messages.append(floor_msg)
        factors.append(
            Factor(
                code="critical_floor_adjustment",
                source="heuristic",
                severity="critical",
                weight=0,
                contribution=floor_adjustment,
                critical_floor=True,
                message=floor_msg,
            )
        )

    disclaimer = HYBRID_DISCLAIMER if analysis_mode != "heuristic_only" else HEURISTIC_ONLY_DISCLAIMER

    return HybridResult(
        risk_level=_score_to_risk_level(s_final),
        score=s_final,
        heuristic_score=h_score,
        analysis_mode=analysis_mode,
        findings=messages,
        disclaimer=disclaimer,
        ml_signal=MlSignal(
            status=top_status,
            ml_applied_delta=ml_applied_delta,
            floor_adjustment=floor_adjustment,
            applied_delta=applied_delta,
            overlap_ratio=overlap_ratio,
            skew_guard_applied=skew_guard_applied,
            url_model=url_signal,
            message_model=None,
            embedded_url_model=None,
            embedded_url_warning=None,
        ),
        factors=factors,
        model_version=version,
    )


def fuse_message_analysis(
    raw_findings: list[Finding],
    *,
    enable_ml: bool,
    message_outcome: ModelOutcome,
    embedded_url_outcome: ModelOutcome,
) -> HybridResult:
    """Combine deterministic message findings with message ML only.

    Embedded URL model scores are reported strictly as separate supporting evidence
    and are NEVER added to ``score``, ``ml_applied_delta``, or message overlap.
    """
    deduped = _deduplicate_findings(raw_findings)

    if not enable_ml:
        msg_status: SubModelStatus = "disabled"
        emb_status: SubModelStatus = "disabled"
        top_status: TopLevelMlStatus = "disabled"
        analysis_mode: AnalysisMode = "heuristic_only"
        eval_msg_score: float | None = None
        msg_version: str | None = None
        eval_emb_score: float | None = None
        emb_version: str | None = None
        emb_eval_count = 0
        emb_skip_count = 0
        combined_version: str | None = None
    else:
        normalized_msg = _normalize_outcome(message_outcome)
        normalized_emb = _normalize_outcome(embedded_url_outcome)
        msg_status = normalized_msg.status
        emb_status = normalized_emb.status
        emb_eval_count = normalized_emb.evaluated_url_count
        emb_skip_count = normalized_emb.skipped_url_count

        # Build applicable model status set (skipped URLs are non-applicable).
        applicable: list[SubModelStatus] = [msg_status]
        if emb_status not in {"skipped_no_urls", "skipped_invalid_input"}:
            applicable.append(emb_status)

        if all(st == "evaluated" for st in applicable):
            top_status = "evaluated"
            analysis_mode = "hybrid_heuristic_ml"
        elif any(st == "evaluated" for st in applicable) and any(
            st in {"unavailable", "inference_error"} for st in applicable
        ):
            top_status = "partial"
            analysis_mode = "hybrid_partial_ml"
        elif any(st == "inference_error" for st in applicable):
            top_status = "inference_error"
            analysis_mode = "heuristic_only"
        else:
            top_status = "unavailable"
            analysis_mode = "heuristic_only"

        if msg_status == "evaluated" and normalized_msg.raw_score is not None:
            eval_msg_score = float(normalized_msg.raw_score)
            msg_version = normalized_msg.model_version
        else:
            eval_msg_score = None
            msg_version = None

        if emb_status == "evaluated" and normalized_emb.raw_score is not None:
            eval_emb_score = float(normalized_emb.raw_score)
            emb_version = normalized_emb.model_version
        else:
            eval_emb_score = None
            emb_version = None

        versions = [v for v in (msg_version, emb_version) if v]
        combined_version = "+".join(versions) if versions else None

    (
        h_score,
        m_eff,
        ml_applied_delta,
        floor_adjustment,
        applied_delta,
        overlap_ratio,
        _,
        s_final,
    ) = _compute_fusion(deduped, eval_msg_score, is_url=False)

    msg_band = _band_for_score(eval_msg_score) if eval_msg_score is not None else None
    emb_band = _band_for_score(eval_emb_score) if eval_emb_score is not None else None

    message_signal = SingleModelSignal(
        status=msg_status,
        model_name=MESSAGE_MODEL_NAME,
        model_version=msg_version,
        raw_score=round(eval_msg_score, 6) if eval_msg_score is not None else None,
        band=msg_band,
        note=_single_model_note(msg_status, "UCI SMS Spam Collection (2011)"),
    )
    embedded_signal = EmbeddedUrlModelSignal(
        status=emb_status,
        model_name=URL_MODEL_NAME,
        model_version=emb_version,
        max_raw_score=round(eval_emb_score, 6) if eval_emb_score is not None else None,
        band=emb_band,
        evaluated_url_count=emb_eval_count,
        skipped_url_count=emb_skip_count,
        note=_embedded_url_note(emb_status),
    )

    factors = _heuristic_factors(deduped)
    messages = [f.message for f in deduped] if deduped else ["No indicators were found by the current baseline rules."]

    if eval_msg_score is not None and msg_band is not None and ml_applied_delta > 0:
        ml_msg = (
            f"Message pattern classifier reported a {msg_band} similarity signal to spam/scam "
            f"messages in benchmark training data (model score: {round(eval_msg_score * 100)}/100; "
            f"corroborating bonus: +{ml_applied_delta} after message-evidence overlap discounting)."
        )
        messages.append(ml_msg)
        factors.append(
            Factor(
                code="ml_message_pattern",
                source="ml",
                severity=_ml_severity(msg_band),
                weight=m_eff,
                contribution=ml_applied_delta,
                critical_floor=False,
                message=ml_msg,
            )
        )

    embedded_warning: str | None = None
    if eval_emb_score is not None and emb_band is not None and eval_emb_score >= EMBEDDED_URL_WARNING_THRESHOLD:
        embedded_warning = (
            f"Separate link check notice: the URL pattern model flagged {emb_eval_count} embedded "
            f"link(s) as resembling patterns seen in benchmark phishing URLs "
            f"(max model score: {round(eval_emb_score * 100)}/100, {emb_band}). "
            f"This does NOT confirm phishing and is NOT included in the message risk score above ({s_final}/100). "
            "Inspect the link separately before opening."
        )
        factors.append(
            Factor(
                code="ml_embedded_url_supporting",
                source="ml",
                severity="info",
                weight=0,
                contribution=0,
                critical_floor=False,
                message=(
                    f"Separate link check notice: excluded from message score; max URL "
                    f"benchmark-pattern score {round(eval_emb_score * 100)}/100 ({emb_band}). "
                    "Does not confirm phishing."
                ),
            )
        )

    if floor_adjustment > 0:
        floor_msg = (
            f"Critical safety floor adjustment (+{floor_adjustment}) to enforce minimum "
            "severity — not an ML contribution."
        )
        messages.append(floor_msg)
        factors.append(
            Factor(
                code="critical_floor_adjustment",
                source="heuristic",
                severity="critical",
                weight=0,
                contribution=floor_adjustment,
                critical_floor=True,
                message=floor_msg,
            )
        )

    disclaimer = HYBRID_DISCLAIMER if analysis_mode != "heuristic_only" else HEURISTIC_ONLY_DISCLAIMER

    return HybridResult(
        risk_level=_score_to_risk_level(s_final),
        score=s_final,
        heuristic_score=h_score,
        analysis_mode=analysis_mode,
        findings=messages,
        disclaimer=disclaimer,
        ml_signal=MlSignal(
            status=top_status,
            ml_applied_delta=ml_applied_delta,
            floor_adjustment=floor_adjustment,
            applied_delta=applied_delta,
            overlap_ratio=overlap_ratio,
            skew_guard_applied=False,
            url_model=None,
            message_model=message_signal,
            embedded_url_model=embedded_signal,
            embedded_url_warning=embedded_warning,
        ),
        factors=factors,
        model_version=combined_version,
    )
