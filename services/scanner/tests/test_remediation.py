import io
import json
import logging
import tarfile
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app, get_http_client, get_llm_http_client
from app.redaction import contains_unredacted_secret, sanitize_prompt_text
from app.remediation import (
    RemediationConfig,
    enrich_scan_with_remediation,
    load_remediation_config,
)
from app.schemas import FindingCreate, ScanResult
from tests.fixtures import build_vulnerable_repo


def _make_sample_scan_result() -> ScanResult:
    pem_block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAsupersecretkeymaterial\n"
        "-----END RSA PRIVATE KEY-----"
    )
    findings = [
        FindingCreate(
            rule_id="DEP_LOCK",
            category="dependencies",
            severity="low",
            title="Missing lockfile",
            description="Add package-lock.json",
            file_path="package.json",
            line_number=None,
            evidence_redacted=None,
            remediation="Commit lockfile.",
        ),
        FindingCreate(
            rule_id="SEC_LEAK",
            category="secrets",
            severity="critical",
            title="Leaked credentials in config",
            description="Contact admin@internal-startup.io or fix DATABASE_URL",
            file_path="src/config.py",
            line_number=12,
            evidence_redacted=(
                f"DB_URL=postgres://appuser:SuperSecretDbPass99@db.prod.local:5432/app\n"
                f"API_KEY=sk-proj-TestOpenAISecretKey9876543210\n{pem_block}"
            ),
            remediation="Move secrets to a vault or environment variables.",
        ),
        FindingCreate(
            rule_id="AUTH_JWT",
            category="auth",
            severity="high",
            title="Weak JWT verification",
            description="Authorization: Bearer eyJhbGciOiJIUzI1NiJ9SecretTokenPayload",
            file_path="src/auth.py",
            line_number=28,
            evidence_redacted="jwt.decode(token, verify=False)",
            remediation="Enable signature and algorithm verification.",
        ),
    ]
    return ScanResult(
        owner="ankit-0903",
        repo="prodvet",
        ref="main",
        files_scanned=10,
        risk_score=72,
        verdict="rebuild_recommended",
        summary="3 findings detected",
        findings=findings,
    )


def _archive_dir(source_dir: Path, top_prefix: str = "ankit-0903-vuln-sha123") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for file_path in sorted(source_dir.rglob("*")):
            if file_path.is_file():
                rel = file_path.relative_to(source_dir).as_posix()
                tar.add(file_path, arcname=f"{top_prefix}/{rel}")
    return buf.getvalue()


def test_prompt_sanitizer_scrubs_secrets_pem_uris_and_emails() -> None:
    raw = (
        "Owner: founder@company.dev\n"
        "DB=postgresql://admin:RealPassword123@db.internal:5432/prod\n"
        "Authorization: Bearer abcdef1234567890Secret\n"
        "OPENAI_KEY=sk-proj-RealKeyMaterial1234567890\n"
        'requests.get("https://service.invalid", verify=False) # PASSWORD=Fleet.prod.42\n'
        'PASSWORD="MyRealLinePassword99"; TOKEN_MASKED="abcd••••wxyz"\n'
        "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w\n-----END PRIVATE KEY-----"
    )
    sanitized = sanitize_prompt_text(raw)

    assert "founder@company.dev" not in sanitized
    assert "[REDACTED EMAIL]" in sanitized
    assert "RealPassword123" not in sanitized
    assert "abcdef1234567890Secret" not in sanitized
    assert "sk-proj-RealKeyMaterial1234567890" not in sanitized
    assert "Fleet.prod.42" not in sanitized
    assert "MyRealLinePassword99" not in sanitized
    assert "PASSWORD=[REDACTED]" in sanitized
    assert 'TOKEN_MASKED="abcd••••wxyz"' in sanitized
    assert "MIIBVQIBADANBgkqhkiG9w" not in sanitized
    assert "[REDACTED PRIVATE KEY BLOCK]" in sanitized
    assert not contains_unredacted_secret(sanitized)

    assert contains_unredacted_secret("postgresql://u:RealPassword123@localhost/app")
    assert contains_unredacted_secret("PASSWORD=Fleet.prod.42")
    assert contains_unredacted_secret(
        'PASSWORD="MyRealLinePassword99"; SECRET_MASKED="abcd••••wxyz"'
    )
    assert not contains_unredacted_secret("postgresql://u:[REDACTED]@localhost/app")
    assert not contains_unredacted_secret("PASSWORD=[REDACTED]")


def test_load_remediation_config_requires_explicit_enable_and_safe_url() -> None:
    cfg = load_remediation_config({})
    assert cfg.enabled is False

    # Key present, toggle unset -> cleanly disabled
    unset_toggle_cfg = load_remediation_config({"OPENAI_API_KEY": "sk-test-12345678901234567890"})
    assert unset_toggle_cfg.enabled is False

    disabled_cfg = load_remediation_config(
        {"OPENAI_API_KEY": "sk-test-12345678901234567890", "ENABLE_LLM_REMEDIATION": "false"}
    )
    assert disabled_cfg.enabled is False

    enabled_cfg = load_remediation_config(
        {"OPENAI_API_KEY": "sk-test-12345678901234567890", "ENABLE_LLM_REMEDIATION": "true"}
    )
    assert enabled_cfg.enabled is True
    assert enabled_cfg.base_url == "https://api.openai.com/v1"

    # Rejected custom URL must disable remediation rather than falling back to OpenAI
    unsafe_url_cfg = load_remediation_config(
        {
            "LLM_API_KEY": "sk-test-12345678901234567890",
            "ENABLE_LLM_REMEDIATION": "true",
            "LLM_BASE_URL": "http://remote-insecure.example.com/v1",
        }
    )
    assert unsafe_url_cfg.enabled is False
    assert unsafe_url_cfg.base_url == ""

    malformed_url_cfg = load_remediation_config(
        {
            "LLM_API_KEY": "sk-test-12345678901234567890",
            "ENABLE_LLM_REMEDIATION": "false",
            "LLM_BASE_URL": "https://[",
        }
    )
    assert malformed_url_cfg.enabled is False
    assert malformed_url_cfg.base_url == ""

    bad_port_cfg = load_remediation_config(
        {
            "LLM_API_KEY": "sk-test-12345678901234567890",
            "ENABLE_LLM_REMEDIATION": "true",
            "LLM_BASE_URL": "https://provider.invalid:abc/v1",
        }
    )
    assert bad_port_cfg.enabled is False
    assert bad_port_cfg.base_url == ""
    assert (
        enrich_scan_with_remediation(_make_sample_scan_result(), config=bad_port_cfg)
        == _make_sample_scan_result()
    )


def test_disabled_remediation_makes_zero_http_calls() -> None:
    called = False

    def fail_if_called(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    client = httpx.Client(transport=httpx.MockTransport(fail_if_called))
    result = _make_sample_scan_result()
    out = enrich_scan_with_remediation(
        result,
        config=RemediationConfig(enabled=False, api_key=""),
        client=client,
    )

    assert called is False
    assert out.ai_remediation_applied is False
    assert out.ai_summary is None
    assert out == result


def test_remediation_enriches_findings_and_never_sends_or_leaks_secrets() -> None:
    api_key = "sk-proj-RealLlmApiKeySecretValue987654"
    oauth_token = "ghp_CallerGitHubTokenSecretValue12345"
    captured_payloads: list[str] = []

    def llm_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == f"Bearer {api_key}"
        body_text = request.content.decode("utf-8")
        captured_payloads.append(body_text)

        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": (
                                        f"Rotate leaked key and avoid echoing {api_key} "
                                        f"or {oauth_token}."
                                    ),
                                    "fixes": [
                                        {
                                            "index": 0,
                                            "guidance": "Store secrets in Secrets Manager.",
                                            "patch": (
                                                "- API_KEY=...\n+ API_KEY=os.environ['API_KEY']"
                                            ),
                                        },
                                        {
                                            "index": True,
                                            "guidance": "Boolean index must be ignored.",
                                        },
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(llm_handler))
    result = _make_sample_scan_result()
    enriched = enrich_scan_with_remediation(
        result,
        config=RemediationConfig(enabled=True, api_key=api_key),
        extra_secrets=[oauth_token],
        client=client,
    )

    assert len(captured_payloads) == 1
    sent = captured_payloads[0]
    for leaked in (
        "SuperSecretDbPass99",
        "sk-proj-TestOpenAISecretKey9876543210",
        "MIIEowIBAAKCAQEAsupersecretkeymaterial",
        "admin@internal-startup.io",
        "eyJhbGciOiJIUzI1NiJ9SecretTokenPayload",
        api_key,
        oauth_token,
    ):
        assert leaked not in sent

    assert enriched.ai_remediation_applied is True
    assert enriched.ai_summary is not None
    assert api_key not in enriched.ai_summary
    assert oauth_token not in enriched.ai_summary

    # Index 0 in prioritized order is the critical SEC_LEAK finding (index 1 in original list)
    sec_finding = enriched.findings[1]
    assert "AI Remediation:" in sec_finding.remediation
    assert "Store secrets in Secrets Manager." in sec_finding.remediation
    assert "Suggested Patch:" in sec_finding.remediation
    # Boolean index=True must NOT enrich high finding at prioritized index 1
    assert "Boolean index must be ignored." not in enriched.findings[2].remediation


@pytest.mark.parametrize("mode", ["http_error", "timeout", "bad_json"])
def test_remediation_degrades_gracefully_on_failures(mode: str) -> None:
    def failing_handler(_request: httpx.Request) -> httpx.Response:
        if mode == "timeout":
            raise httpx.ReadTimeout("LLM timed out")
        if mode == "bad_json":
            return httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})
        return httpx.Response(503, json={"error": "upstream unavailable"})

    client = httpx.Client(transport=httpx.MockTransport(failing_handler))
    result = _make_sample_scan_result()
    out = enrich_scan_with_remediation(
        result,
        config=RemediationConfig(enabled=True, api_key="sk-test-key-12345678901234567890"),
        client=client,
    )

    assert out.ai_remediation_applied is False
    assert out.ai_summary is None
    assert out == result


def test_remediation_aborts_slow_trickle_stream_after_total_deadline(
    caplog: pytest.LogCaptureFixture,
) -> None:
    valid_payload = json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "summary": "Should not be applied when deadline expires.",
                                "fixes": [{"index": 0, "guidance": "Apply remediation safely."}],
                            }
                        )
                    }
                }
            ]
        }
    ).encode("utf-8")
    chunk_size = max(1, len(valid_payload) // 4)
    parts = [valid_payload[i : i + chunk_size] for i in range(0, len(valid_payload), chunk_size)]

    class SlowTrickleStream(httpx.SyncByteStream):
        def __iter__(self):
            for chunk in parts:
                time.sleep(0.03)
                yield chunk

    def streaming_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=SlowTrickleStream())

    client = httpx.Client(transport=httpx.MockTransport(streaming_handler))
    result = _make_sample_scan_result()
    with caplog.at_level(logging.WARNING, logger="app.remediation"):
        out = enrich_scan_with_remediation(
            result,
            config=RemediationConfig(
                enabled=True,
                api_key="sk-test-key-12345678901234567890",
                timeout_seconds=0.05,
            ),
            client=client,
        )

    assert out.ai_remediation_applied is False
    assert out == result
    assert "error_type=RemediationTimeoutError" in caplog.text


def test_post_scan_endpoint_applies_optional_remediation_with_mock_llm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-EndpointTestKey1234567890")
    monkeypatch.setenv("ENABLE_LLM_REMEDIATION", "true")
    vuln_tgz = _archive_dir(build_vulnerable_repo(tmp_path / "vulnerable_repo"))

    def github_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                302,
                headers={"Location": "https://codeload.github.com/vuln-app/tar.gz/main"},
            )
        return httpx.Response(200, content=vuln_tgz)

    def llm_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "Prioritize secret rotation and CORS lockdown.",
                                    "fixes": [
                                        {
                                            "index": 0,
                                            "guidance": (
                                                "Remove .env from git history and rotate keys."
                                            ),
                                        }
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    gh_client = httpx.Client(transport=httpx.MockTransport(github_handler))
    llm_client = httpx.Client(transport=httpx.MockTransport(llm_handler))
    app.dependency_overrides[get_http_client] = lambda: gh_client
    app.dependency_overrides[get_llm_http_client] = lambda: llm_client
    try:
        client = TestClient(app)
        resp = client.post(
            "/scan",
            json={"owner": "ankit-0903", "repo": "vuln-app", "ref": "main"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ai_remediation_applied"] is True
        assert "CORS lockdown" in data["ai_summary"]
    finally:
        app.dependency_overrides.clear()
        gh_client.close()
        llm_client.close()


def test_post_scan_respects_include_ai_remediation_false(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-EndpointTestKey1234567890")
    monkeypatch.setenv("ENABLE_LLM_REMEDIATION", "true")
    vuln_tgz = _archive_dir(build_vulnerable_repo(tmp_path / "vulnerable_repo_optout"))
    llm_called = False

    def github_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                302,
                headers={"Location": "https://codeload.github.com/vuln-app/tar.gz/main"},
            )
        return httpx.Response(200, content=vuln_tgz)

    def llm_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal llm_called
        llm_called = True
        return httpx.Response(200, json={})

    gh_client = httpx.Client(transport=httpx.MockTransport(github_handler))
    llm_client = httpx.Client(transport=httpx.MockTransport(llm_handler))
    app.dependency_overrides[get_http_client] = lambda: gh_client
    app.dependency_overrides[get_llm_http_client] = lambda: llm_client
    try:
        client = TestClient(app)
        resp = client.post(
            "/scan",
            json={
                "owner": "ankit-0903",
                "repo": "vuln-app",
                "ref": "main",
                "include_ai_remediation": False,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert llm_called is False
        assert data["ai_remediation_applied"] is False
    finally:
        app.dependency_overrides.clear()
        gh_client.close()
        llm_client.close()


def test_unsafe_prompt_guard_blocks_outbound_call_when_secret_remains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    def llm_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    monkeypatch.setattr("app.remediation.contains_unredacted_secret", lambda _text: True)
    client = httpx.Client(transport=httpx.MockTransport(llm_handler))
    result = _make_sample_scan_result()
    out = enrich_scan_with_remediation(
        result,
        config=RemediationConfig(enabled=True, api_key="sk-test-key-12345678901234567890"),
        client=client,
    )

    assert called is False
    assert out.ai_remediation_applied is False
    assert out == result


def test_post_scan_completes_cleanly_when_malformed_llm_url_and_disabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-EndpointTestKey1234567890")
    monkeypatch.setenv("ENABLE_LLM_REMEDIATION", "false")
    monkeypatch.setenv("LLM_BASE_URL", "https://[")
    vuln_tgz = _archive_dir(build_vulnerable_repo(tmp_path / "vulnerable_repo_bad_url"))

    def github_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                302,
                headers={"Location": "https://codeload.github.com/vuln-app/tar.gz/main"},
            )
        return httpx.Response(200, content=vuln_tgz)

    gh_client = httpx.Client(transport=httpx.MockTransport(github_handler))
    app.dependency_overrides[get_http_client] = lambda: gh_client
    try:
        client = TestClient(app)
        resp = client.post(
            "/scan",
            json={"owner": "ankit-0903", "repo": "vuln-app", "ref": "main"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ai_remediation_applied"] is False
        assert data["verdict"] == "rebuild_recommended"
    finally:
        app.dependency_overrides.clear()
        gh_client.close()
