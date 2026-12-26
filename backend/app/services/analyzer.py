from app.schemas import AnalysisRequest, AnalysisResponse
from app.services.findings import Finding
from app.services.message_analyzer import analyze_message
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


def analyze_input(request: AnalysisRequest) -> AnalysisResponse:
    raw_findings = (
        analyze_url(request.content)
        if request.content_type == "url"
        else analyze_message(request.content)
    )
    findings = _deduplicate_findings(raw_findings)
    score = min(100, sum(f.weight for f in findings))

    if not findings:
        risk = "low"
        messages = ["No indicators were found by the current baseline rules."]
    elif score >= HIGH_THRESHOLD:
        risk = "high"
        messages = [f.message for f in findings]
    elif score >= MEDIUM_THRESHOLD:
        risk = "medium"
        messages = [f.message for f in findings]
    else:
        risk = "low"
        messages = [f.message for f in findings]

    return AnalysisResponse(
        risk_level=risk,
        score=score,
        findings=messages,
        disclaimer=(
            "This is a rule-based educational baseline, not a definitive verdict. "
            "A low score does not prove that content is safe; a high score does not prove fraud."
        ),
    )
