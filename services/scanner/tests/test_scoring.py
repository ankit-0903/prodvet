from app.schemas import Category, FindingCreate, Severity
from app.scoring import evaluate_scan_score


def _make_finding(
    *,
    rule_id: str = "RULE_1",
    category: Category = "config",
    severity: Severity = "medium",
    file_path: str = "src/app.ts",
    line_number: int = 10,
) -> FindingCreate:
    return FindingCreate(
        rule_id=rule_id,
        category=category,
        severity=severity,
        title=f"{rule_id} title",
        description="Synthetic finding for scoring tests",
        file_path=file_path,
        line_number=line_number,
        evidence_redacted="redacted",
        remediation="Apply remediation",
    )


def test_clean_findings_produce_production_ready_and_all_passing_categories() -> None:
    evaluation = evaluate_scan_score([], files_scanned=18)

    assert evaluation.risk_score == 0
    assert evaluation.verdict == "production_ready"
    assert "0 security findings" in evaluation.summary
    assert len(evaluation.category_breakdown) == 6
    assert all(
        item.status == "pass" and item.finding_count == 0 and item.risk_score == 0
        for item in evaluation.category_breakdown
    )
    assert len(evaluation.verdict_rationale) == 1


def test_single_high_or_low_findings_trigger_fix_required() -> None:
    findings = [
        _make_finding(rule_id="CFG_DEBUG", category="config", severity="medium"),
        _make_finding(rule_id="DEP_LOCK", category="dependencies", severity="low"),
    ]
    evaluation = evaluate_scan_score(findings, files_scanned=10)

    # 7 * 1.0 + 3 * 0.9 = 9.7 -> 10
    assert evaluation.risk_score == 10
    assert evaluation.verdict == "fix_required"
    by_cat = {item.category: item for item in evaluation.category_breakdown}
    assert by_cat["config"].status == "warn"
    assert by_cat["dependencies"].status == "warn"
    assert by_cat["secrets"].status == "pass"


def test_secrets_weight_exceeds_dependencies_and_systemic_critical_triggers_rebuild() -> None:
    # 1 critical secret (25 * 1.35 = 33.75 -> 34) + 1 low config (3) + 1 low dep (2.7) + 10 penalty
    findings = [
        _make_finding(rule_id="SEC_ENV", category="secrets", severity="critical"),
        _make_finding(rule_id="CFG_HELMET", category="config", severity="low"),
        _make_finding(rule_id="DEP_LOCK", category="dependencies", severity="low"),
    ]
    evaluation = evaluate_scan_score(findings, files_scanned=12)

    assert evaluation.verdict == "rebuild_recommended"
    assert evaluation.risk_score == 49
    by_cat = {item.category: item for item in evaluation.category_breakdown}
    assert by_cat["secrets"].status == "fail"
    assert by_cat["secrets"].risk_score == 34
    assert any("multi-domain" in reason.lower() for reason in evaluation.verdict_rationale)


def test_two_criticals_trigger_rebuild_and_clamps_score_at_100() -> None:
    findings = [
        _make_finding(
            rule_id=f"SQL_{i}", category="database", severity="critical", line_number=i + 1
        )
        for i in range(5)
    ]
    evaluation = evaluate_scan_score(findings, files_scanned=20)

    assert evaluation.risk_score == 100
    assert evaluation.verdict == "rebuild_recommended"
    by_cat = {item.category: item for item in evaluation.category_breakdown}
    assert by_cat["database"].risk_score == 100
    assert by_cat["database"].status == "fail"


def test_half_point_totals_use_consistent_half_up_rounding() -> None:
    # 2 critical database findings: 2 * 25 * 1.25 = 62.5 -> rounds half-up to 63
    findings = [
        _make_finding(rule_id="SQL_1", category="database", severity="critical", line_number=10),
        _make_finding(rule_id="SQL_2", category="database", severity="critical", line_number=20),
    ]
    evaluation = evaluate_scan_score(findings, files_scanned=8)

    assert evaluation.risk_score == 63
    assert evaluation.verdict == "rebuild_recommended"
    by_cat = {item.category: item for item in evaluation.category_breakdown}
    assert by_cat["database"].weighted_points == 63
    assert by_cat["database"].risk_score == 63
