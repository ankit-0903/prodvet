import pytest
from pydantic import ValidationError

from app.schemas import FindingCreate, ScanRequest, ScanResult


def test_scan_request_normalizes_valid_inputs_and_hides_token() -> None:
    req = ScanRequest(
        owner="Ankit-0903",
        repo="ProdVet",
        ref="feature/v1.0",
        github_token="ghp_secret_token_value",
    )

    assert req.owner == "ankit-0903"
    assert req.repo == "prodvet"
    assert req.ref == "feature/v1.0"
    assert "ghp_secret_token_value" not in repr(req)
    assert req.github_token is not None
    assert req.github_token.get_secret_value() == "ghp_secret_token_value"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"owner": "../evil", "repo": "prodvet"},
        {"owner": "ankit-0903", "repo": ".."},
        {"owner": "ankit-0903", "repo": "prodvet", "ref": "../../etc/passwd"},
        {"owner": "ankit-0903", "repo": "prodvet", "ref": "-flag"},
        {"owner": "ankit-0903", "repo": "prodvet", "ref": "main.lock"},
        {"owner": "ankit-0903", "repo": "prodvet", "ref": "release//v1"},
    ],
)
def test_scan_request_rejects_unsafe_identifiers(kwargs: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        ScanRequest(**kwargs)


def test_finding_and_scan_result_contracts() -> None:
    finding = FindingCreate(
        rule_id="SEC-001",
        category="secrets",
        severity="critical",
        title="Committed .env file",
        description="Environment secrets committed to version control.",
        file_path=".env",
        line_number=2,
        evidence_redacted="OPENAI_API_KEY=sk-proj-****1234",
        remediation="Remove .env from git history and rotate keys.",
    )
    result = ScanResult(
        owner="ankit-0903",
        repo="prodvet",
        ref="main",
        files_scanned=12,
        risk_score=25,
        verdict="fix_required",
        findings=[finding],
    )

    assert result.findings[0].rule_id == "SEC-001"
    assert result.verdict == "fix_required"
