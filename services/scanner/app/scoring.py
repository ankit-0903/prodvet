from collections import Counter
from dataclasses import dataclass

from app.schemas import Category, CategoryScore, CategoryStatus, FindingCreate, Severity, Verdict

CATEGORY_ORDER: tuple[Category, ...] = (
    "secrets",
    "auth",
    "database",
    "config",
    "dependencies",
    "architecture",
)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 3,
}

CATEGORY_MULTIPLIER_BPS: dict[Category, int] = {
    "secrets": 135,
    "auth": 125,
    "database": 125,
    "architecture": 110,
    "config": 100,
    "dependencies": 90,
}

REBUILD_RISK_SCORE_THRESHOLD = 60
REBUILD_CRITICAL_COUNT_THRESHOLD = 2
MULTI_DOMAIN_PENALTY_MIN_CATEGORIES = 3
MULTI_DOMAIN_PENALTY_POINTS = 10


def _round_half_up_hundredths(scaled_points: int) -> int:
    """Round exact integer hundredths half-up to match API integer scoring."""
    return (scaled_points + 50) // 100


@dataclass(frozen=True)
class ScoreEvaluation:
    """Deterministic Fix-or-Rebuild evaluation output."""

    risk_score: int
    verdict: Verdict
    summary: str
    category_breakdown: list[CategoryScore]
    verdict_rationale: list[str]


def _compute_category_scores(findings: list[FindingCreate]) -> list[CategoryScore]:
    by_category: dict[Category, list[FindingCreate]] = {cat: [] for cat in CATEGORY_ORDER}
    for item in findings:
        by_category[item.category].append(item)

    scores: list[CategoryScore] = []
    for category in CATEGORY_ORDER:
        items = by_category[category]
        counts = Counter(item.severity for item in items)
        multiplier_bps = CATEGORY_MULTIPLIER_BPS[category]
        weighted_points = _round_half_up_hundredths(
            sum(SEVERITY_WEIGHTS[item.severity] * multiplier_bps for item in items)
        )
        cat_risk = min(100, weighted_points)

        if counts["critical"] > 0 or cat_risk >= 40:
            status: CategoryStatus = "fail"
        elif items:
            status = "warn"
        else:
            status = "pass"

        scores.append(
            CategoryScore(
                category=category,
                finding_count=len(items),
                critical=counts["critical"],
                high=counts["high"],
                medium=counts["medium"],
                low=counts["low"],
                weighted_points=weighted_points,
                risk_score=cat_risk,
                status=status,
            )
        )
    return scores


def evaluate_scan_score(findings: list[FindingCreate], files_scanned: int) -> ScoreEvaluation:
    """Evaluate overall risk score, category breakdown, and Fix-or-Rebuild verdict."""
    category_breakdown = _compute_category_scores(findings)

    if not findings:
        return ScoreEvaluation(
            risk_score=0,
            verdict="production_ready",
            summary=f"Scanned {files_scanned} files with 0 security findings.",
            category_breakdown=category_breakdown,
            verdict_rationale=[
                "No security or configuration findings were detected across scanned files."
            ],
        )

    counts = Counter(item.severity for item in findings)
    failing_categories = sum(1 for item in category_breakdown if item.finding_count > 0)
    raw_scaled = sum(
        SEVERITY_WEIGHTS[item.severity] * CATEGORY_MULTIPLIER_BPS[item.category]
        for item in findings
    )

    has_severe = counts["critical"] > 0 or counts["high"] > 0
    systemic_penalty = (
        MULTI_DOMAIN_PENALTY_POINTS
        if failing_categories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES and has_severe
        else 0
    )
    risk_score = min(100, _round_half_up_hundredths(raw_scaled + systemic_penalty * 100))

    if (
        risk_score >= REBUILD_RISK_SCORE_THRESHOLD
        or counts["critical"] >= REBUILD_CRITICAL_COUNT_THRESHOLD
        or (counts["critical"] >= 1 and failing_categories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES)
    ):
        verdict: Verdict = "rebuild_recommended"
    else:
        verdict = "fix_required"

    rationale: list[str] = [
        (
            f"Detected {len(findings)} findings across {failing_categories} "
            f"security domains (risk score {risk_score}/100)."
        )
    ]

    if counts["critical"] >= REBUILD_CRITICAL_COUNT_THRESHOLD:
        rationale.append(
            f"{counts['critical']} critical-severity findings meet or exceed the "
            f"critical rebuild limit ({REBUILD_CRITICAL_COUNT_THRESHOLD})."
        )
    elif risk_score >= REBUILD_RISK_SCORE_THRESHOLD:
        rationale.append(
            f"Weighted risk score ({risk_score}/100) meets or exceeds the "
            f"rebuild threshold ({REBUILD_RISK_SCORE_THRESHOLD})."
        )
    elif counts["critical"] >= 1 and failing_categories >= MULTI_DOMAIN_PENALTY_MIN_CATEGORIES:
        rationale.append(
            f"Critical finding compounded by multi-domain exposure across "
            f"{failing_categories} categories triggers rebuild recommendation."
        )
    else:
        rationale.append(
            "Overall risk remains below rebuild thresholds; resolve highlighted "
            "findings before production deployment."
        )

    if systemic_penalty > 0:
        rationale.append(
            f"Applied +{MULTI_DOMAIN_PENALTY_POINTS} multi-domain penalty for severe "
            f"findings spanning {failing_categories} categories."
        )

    top_categories = sorted(
        (cat for cat in category_breakdown if cat.finding_count > 0),
        key=lambda cat: (-cat.risk_score, -cat.finding_count, cat.category),
    )[:2]
    for cat in top_categories:
        rationale.append(
            f"Elevated risk in {cat.category} ({cat.risk_score}/100: "
            f"{cat.critical} critical, {cat.high} high, "
            f"{cat.medium} medium, {cat.low} low)."
        )

    summary = (
        f"Scanned {files_scanned} files: {len(findings)} findings "
        f"({counts['critical']} critical, {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low)."
    )

    return ScoreEvaluation(
        risk_score=risk_score,
        verdict=verdict,
        summary=summary,
        category_breakdown=category_breakdown,
        verdict_rationale=rationale,
    )
