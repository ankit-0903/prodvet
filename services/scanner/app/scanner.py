from pathlib import Path

import httpx

from app.analyzers import (
    scan_config,
    scan_dependencies,
    scan_js_routes,
    scan_python_ast,
    scan_secrets,
)
from app.fetcher import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_TIMEOUT_SECONDS,
    temporary_repo_checkout,
)
from app.remediation import RemediationConfig, enrich_scan_with_remediation
from app.schemas import FindingCreate, ScanRequest, ScanResult, Verdict
from app.scoring import evaluate_scan_score
from app.walker import DEFAULT_MAX_SCAN_FILE_BYTES, walk_source_files


def compute_risk_summary(
    findings: list[FindingCreate],
    files_scanned: int,
) -> tuple[int, Verdict, str]:
    """Compute bounded risk score (0-100), verdict, and human-readable scan summary."""
    evaluation = evaluate_scan_score(findings, files_scanned)
    return evaluation.risk_score, evaluation.verdict, evaluation.summary


def scan_directory(
    root_dir: Path,
    *,
    owner: str = "local",
    repo: str = "snapshot",
    ref: str = "main",
    commit_sha: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_SCAN_FILE_BYTES,
) -> ScanResult:
    """Walk root_dir and run all deterministic security analyzers into a ScanResult."""
    scanned_files = walk_source_files(root_dir, max_file_bytes=max_file_bytes)

    raw_findings = [
        *scan_secrets(scanned_files),
        *scan_config(scanned_files),
        *scan_dependencies(scanned_files),
        *scan_js_routes(scanned_files),
        *scan_python_ast(scanned_files),
    ]

    deduped: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()
    for finding in raw_findings:
        key = (finding.rule_id, finding.file_path, finding.line_number)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(finding)

    deduped.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    evaluation = evaluate_scan_score(deduped, len(scanned_files))

    return ScanResult(
        owner=owner,
        repo=repo,
        ref=ref,
        commit_sha=commit_sha,
        files_scanned=len(scanned_files),
        risk_score=evaluation.risk_score,
        verdict=evaluation.verdict,
        summary=evaluation.summary,
        category_breakdown=evaluation.category_breakdown,
        verdict_rationale=evaluation.verdict_rationale,
        findings=deduped,
    )


def scan_github_repository(
    request: ScanRequest,
    *,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_SCAN_FILE_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: httpx.Client | None = None,
    llm_client: httpx.Client | None = None,
    remediation_config: RemediationConfig | None = None,
) -> ScanResult:
    """Fetch a GitHub tarball into an isolated temp directory and run deterministic analyzers."""
    token_value = request.github_token.get_secret_value() if request.github_token else None
    with temporary_repo_checkout(
        request.owner,
        request.repo,
        request.ref,
        github_token=token_value,
        max_archive_bytes=max_archive_bytes,
        max_files=max_files,
        timeout_seconds=timeout_seconds,
        client=client,
    ) as checkout_dir:
        result = scan_directory(
            checkout_dir,
            owner=request.owner,
            repo=request.repo,
            ref=request.ref,
            max_file_bytes=max_file_bytes,
        )

    if not request.include_ai_remediation:
        return result

    return enrich_scan_with_remediation(
        result,
        config=remediation_config,
        extra_secrets=[token_value] if token_value else (),
        client=llm_client,
    )
