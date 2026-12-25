import io
import tarfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.main import app, get_http_client
from app.scanner import scan_directory
from tests.fixtures import build_clean_repo, build_vulnerable_repo


def _archive_directory(source_dir: Path, top_prefix: str = "ankit-0903-sample-sha123") -> bytes:
    """Create an in-memory .tar.gz GitHub-style archive of source_dir."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for file_path in sorted(source_dir.rglob("*")):
            if file_path.is_file():
                rel = file_path.relative_to(source_dir).as_posix()
                tar.add(file_path, arcname=f"{top_prefix}/{rel}")
    return buf.getvalue()


def test_scan_directory_clean_fixture_returns_production_ready(tmp_path: Path) -> None:
    clean_dir = build_clean_repo(tmp_path / "clean_repo")
    result = scan_directory(clean_dir, owner="ankit-0903", repo="clean-sample")

    assert result.files_scanned == 6
    assert result.risk_score == 0
    assert result.verdict == "production_ready"
    assert result.findings == []
    assert "0 security findings" in result.summary


def test_scan_directory_vulnerable_fixture_detects_all_categories_and_redacts(
    tmp_path: Path,
) -> None:
    vuln_dir = build_vulnerable_repo(tmp_path / "vulnerable_repo")
    result = scan_directory(vuln_dir, owner="ankit-0903", repo="vuln-sample")

    categories = {item.category for item in result.findings}
    rule_ids = {item.rule_id for item in result.findings}

    assert categories == {"secrets", "config", "dependencies"}
    assert {
        "SEC_DOTENV_COMMITTED",
        "SEC_NEXT_PUBLIC_SECRET",
        "SEC_HIGH_ENTROPY_SECRET",
        "CFG_CORS_WILDCARD_CREDENTIALS",
        "CFG_EXPRESS_MISSING_HELMET",
        "CFG_INSECURE_COOKIE",
        "CFG_DEBUG_ENABLED",
        "CFG_TLS_VERIFY_DISABLED",
        "DEP_MISSING_LOCKFILE",
        "DEP_WILDCARD_VERSION",
        "DEP_RISKY_LIFECYCLE_SCRIPT",
        "DEP_UNPINNED_REQUIREMENT",
        "DEP_INSECURE_REGISTRY_URL",
    } <= rule_ids
    assert result.risk_score >= 60
    assert result.verdict == "rebuild_recommended"

    serialized = result.model_dump_json()
    for secret in (
        "prod_jwt_signing_secret_987654321",
        "vX9!mK2@pL7#qR4$tN8%zB5^wY1&cJ",
        "VulnFixturePass99!",
    ):
        assert secret not in serialized


def test_post_scan_endpoint_runs_end_to_end_tarball_pipeline(tmp_path: Path) -> None:
    clean_tgz = _archive_directory(build_clean_repo(tmp_path / "clean_repo"))
    vuln_tgz = _archive_directory(build_vulnerable_repo(tmp_path / "vulnerable_repo"))
    caller_token = "ghp_" + "SyntheticCallerTokenForTestOnly99"

    def github_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            assert request.headers.get("Authorization") == f"Bearer {caller_token}"
            repo_name = request.url.path.split("/")[3]
            return httpx.Response(
                302,
                headers={"Location": f"https://codeload.github.com/{repo_name}/tar.gz/main"},
            )
        assert request.url.host == "codeload.github.com"
        assert "authorization" not in {k.lower() for k in request.headers}
        payload = clean_tgz if request.url.path.startswith("/clean-app/") else vuln_tgz
        return httpx.Response(200, content=payload)

    mock_client = httpx.Client(transport=httpx.MockTransport(github_handler))
    app.dependency_overrides[get_http_client] = lambda: mock_client
    try:
        client = TestClient(app)

        clean_resp = client.post(
            "/scan",
            json={
                "owner": "Ankit-0903",
                "repo": "Clean-App",
                "ref": "main",
                "github_token": caller_token,
            },
        )
        assert clean_resp.status_code == 200
        clean_data = clean_resp.json()
        assert clean_data["owner"] == "ankit-0903"
        assert clean_data["repo"] == "clean-app"
        assert clean_data["verdict"] == "production_ready"
        assert clean_data["risk_score"] == 0
        assert clean_data["findings"] == []
        assert len(clean_data["category_breakdown"]) == 6
        assert len(clean_data["verdict_rationale"]) >= 1

        vuln_resp = client.post(
            "/scan",
            json={
                "owner": "Ankit-0903",
                "repo": "Vuln-App",
                "ref": "main",
                "github_token": caller_token,
            },
        )
        assert vuln_resp.status_code == 200
        vuln_data = vuln_resp.json()
        assert vuln_data["verdict"] == "rebuild_recommended"
        assert vuln_data["risk_score"] >= 60
        assert {item["category"] for item in vuln_data["findings"]} == {
            "secrets",
            "config",
            "dependencies",
        }
        assert len(vuln_data["category_breakdown"]) == 6
        assert len(vuln_data["verdict_rationale"]) >= 2
        assert caller_token not in vuln_resp.text
        assert "VulnFixturePass99!" not in vuln_resp.text
    finally:
        app.dependency_overrides.clear()
        mock_client.close()


def test_post_scan_maps_fetcher_errors_and_validation_cleanly() -> None:
    caller_token = "ghp_" + "SyntheticErrorTokenTestOnly88"

    def error_handler(request: httpx.Request) -> httpx.Response:
        if "timeout-repo" in request.url.path:
            raise httpx.ReadTimeout("timed out")
        if "redirect-repo" in request.url.path:
            return httpx.Response(302, headers={"Location": "https://evil.example/evil.tgz"})
        return httpx.Response(404)

    mock_client = httpx.Client(transport=httpx.MockTransport(error_handler))
    app.dependency_overrides[get_http_client] = lambda: mock_client
    try:
        client = TestClient(app)

        timeout_resp = client.post(
            "/scan",
            json={"owner": "ankit-0903", "repo": "timeout-repo", "github_token": caller_token},
        )
        assert timeout_resp.status_code == 504
        assert caller_token not in timeout_resp.text

        redirect_resp = client.post(
            "/scan",
            json={"owner": "ankit-0903", "repo": "redirect-repo", "github_token": caller_token},
        )
        assert redirect_resp.status_code == 422
        assert caller_token not in redirect_resp.text

        missing_resp = client.post(
            "/scan",
            json={"owner": "ankit-0903", "repo": "missing-repo", "github_token": caller_token},
        )
        assert missing_resp.status_code == 502
        assert caller_token not in missing_resp.text

        invalid_resp = client.post(
            "/scan",
            json={"owner": "../bad", "repo": "prodvet", "github_token": caller_token},
        )
        assert invalid_resp.status_code == 422
        assert caller_token not in invalid_resp.text
    finally:
        app.dependency_overrides.clear()
        mock_client.close()


def test_scan_directory_redacts_generic_secret_on_same_line_as_debug_config(
    tmp_path: Path,
) -> None:
    inline_secret = "InlineGenericSecretValue99!"
    (tmp_path / "settings.py").write_text(
        f'DEBUG = True; WEBHOOK_SECRET = "{inline_secret}"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path, owner="ankit-0903", repo="mixed-line")

    rules = {item.rule_id for item in result.findings}
    assert {"CFG_DEBUG_ENABLED", "SEC_HIGH_ENTROPY_SECRET"} <= rules
    assert inline_secret not in result.model_dump_json()
