import time
from pathlib import Path

from app.analyzers.secrets import scan_secrets
from app.redaction import is_placeholder_value, redact_line_snippet, redact_secret, shannon_entropy
from app.walker import ScannedFile, walk_source_files


def test_redaction_and_entropy_helpers() -> None:
    assert redact_secret("") == "[REDACTED]"
    assert redact_secret("short12") == "[REDACTED]"
    assert redact_secret("medium1234") == "me••••34"
    masked = redact_secret("super_secret_token_value_123456")
    assert masked == "supe••••3456"
    assert "secret_token" not in masked

    snippet = redact_line_snippet(
        'OPENAI_API_KEY="my_secret_key_value_9999"',
        ["my_secret_key_value_9999"],
    )
    assert "my_secret_key_value_9999" not in snippet
    assert "my_s••••9999" in snippet

    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB9$xK2!mQ7@pL4#zR8") > 3.8

    assert is_placeholder_value("") is True
    assert is_placeholder_value("<YOUR_API_KEY>") is True
    assert is_placeholder_value("your_api_key_here") is True
    assert is_placeholder_value("realProductionSecret987") is False


def test_scan_secrets_detects_signatures_and_redacts_evidence(tmp_path: Path) -> None:
    # Build synthetic tokens dynamically to test detection and redaction cleanly
    openai_tok = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    anthropic_tok = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    gh_tok = "ghp_" + "1234567890abcdefghijklmnopqrstuv"
    aws_tok = "AKIA" + "9876543210ABCDEF"
    stripe_tok = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
    slack_tok = "xoxb-" + "123456789012-1234567890123"
    google_tok = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
    pem_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    db_pass = "SuperSecretDbP4ss!"
    db_uri = f"postgres://produser:{db_pass}@db.prodvet.internal:5432/app"
    placeholder_db = "postgres://postgres:changeme@localhost:5432/dev"

    cfg = tmp_path / "src" / "config.ts"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        "\n".join(
            [
                f'export const OPENAI_KEY = "{openai_tok}";',
                f'export const ANTHROPIC_KEY = "{anthropic_tok}";',
                f'export const GH_TOKEN = "{gh_tok}";',
                f'export const AWS_ID = "{aws_tok}";',
                f'export const STRIPE = "{stripe_tok}";',
                f'export const SLACK = "{slack_tok}";',
                f'export const GOOGLE = "{google_tok}";',
                f'export const PEM = "{pem_header}";',
                f'export const DB = "{db_uri}";',
                f'export const LOCAL_DB = "{placeholder_db}";',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_secrets(walk_source_files(tmp_path))
    rule_ids = {item.rule_id for item in findings}

    assert {
        "SEC_OPENAI_KEY",
        "SEC_ANTHROPIC_KEY",
        "SEC_GITHUB_TOKEN",
        "SEC_AWS_ACCESS_KEY",
        "SEC_STRIPE_SECRET_KEY",
        "SEC_SLACK_TOKEN",
        "SEC_GOOGLE_API_KEY",
        "SEC_PRIVATE_KEY",
        "SEC_DB_CREDENTIALS_URI",
    } == rule_ids

    for finding in findings:
        assert finding.category == "secrets"
        assert finding.evidence_redacted is not None
        for secret in (
            openai_tok,
            anthropic_tok,
            gh_tok,
            aws_tok,
            stripe_tok,
            slack_tok,
            google_tok,
            db_pass,
        ):
            assert secret not in finding.evidence_redacted


def test_scan_secrets_detects_dotenv_leaks_and_allows_templates(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "OPENAI_API_KEY=<YOUR_KEY>\nJWT_SECRET=your_jwt_secret_here\nPORT=4000\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.production").write_text(
        'JWT_SECRET="prod_jwt_signing_key_9988776655"\nPORT=4000\n',
        encoding="utf-8",
    )

    findings = scan_secrets(walk_source_files(tmp_path))

    assert all(item.file_path != ".env.example" for item in findings)
    prod_findings = [item for item in findings if item.file_path == ".env.production"]
    assert any(item.rule_id == "SEC_DOTENV_COMMITTED" for item in prod_findings)
    assert all(
        "prod_jwt_signing_key_9988776655" not in (item.evidence_redacted or "")
        for item in prod_findings
    )


def test_scan_secrets_flags_next_public_secrets_but_ignores_publishable_keys(
    tmp_path: Path,
) -> None:
    (tmp_path / ".env.local").write_text(
        "\n".join(
            [
                "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_12345",
                "NEXT_PUBLIC_SUPABASE_ANON_KEY=anon_public_token",
                'NEXT_PUBLIC_OPENAI_API_KEY="custom_secret_token_987654321"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    page = tmp_path / "src" / "app" / "page.tsx"
    page.parent.mkdir(parents=True)
    page.write_text(
        "const adminKey = process.env.NEXT_PUBLIC_ADMIN_SECRET;\n"
        "const appUrl = process.env.NEXT_PUBLIC_APP_URL;\n",
        encoding="utf-8",
    )

    findings = scan_secrets(walk_source_files(tmp_path))
    next_public = [item for item in findings if item.rule_id == "SEC_NEXT_PUBLIC_SECRET"]

    assert len(next_public) == 2
    assert {item.file_path for item in next_public} == {".env.local", "src/app/page.tsx"}
    for item in next_public:
        assert "custom_secret_token_987654321" not in (item.evidence_redacted or "")
        assert "PUBLISHABLE" not in item.title
        assert "APP_URL" not in item.title


def test_scan_secrets_detects_high_entropy_assignment_without_false_positives(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src" / "auth.py"
    src.parent.mkdir(parents=True)
    src.write_text(
        "\n".join(
            [
                'APP_WEBHOOK_SECRET = "x9K2mP7qR4tV8wZ3yB6nC5vF1gH0jL"',
                'PUBLIC_ENDPOINT_URL = "https://api.prodvet.dev/v1/health/ready"',
                'DOCS_EXAMPLE_SECRET = "your_example_secret_value_here"',
                'TRACE_UUID_TOKEN = "550e8400-e29b-41d4-a716-446655440000"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_secrets(walk_source_files(tmp_path))

    assert len(findings) == 1
    assert findings[0].rule_id == "SEC_HIGH_ENTROPY_SECRET"
    assert findings[0].line_number == 1
    assert "x9K2mP7qR4tV8wZ3yB6nC5vF1gH0jL" not in (findings[0].evidence_redacted or "")


def test_scan_secrets_regression_edge_cases(tmp_path: Path) -> None:
    # 1. .env.defaults and .env.schema are treated as committed dotenv files, not templates
    (tmp_path / ".env.defaults").write_text(
        'API_SECRET="defaults_real_secret_value_123"\n', encoding="utf-8"
    )
    (tmp_path / ".env.schema").write_text(
        'SERVICE_TOKEN="schema_real_secret_value_456"\n', encoding="utf-8"
    )

    # 2. Placeholder/empty NEXT_PUBLIC values suppressed; safe-then-secret caught
    (tmp_path / ".env.example").write_text(
        'NEXT_PUBLIC_API_KEY=your_api_key_here\nNEXT_PUBLIC_ADMIN_SECRET=""\n',
        encoding="utf-8",
    )
    (tmp_path / "web.ts").write_text(
        "\n".join(
            [
                "const keys = [process.env.NEXT_PUBLIC_PUBLISHABLE_API_KEY, "
                "process.env.NEXT_PUBLIC_ADMIN_SECRET];",
                'const cfg = { NEXT_PUBLIC_API_KEY: "" };',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 3. Escaped quotes in dotenv do not leak secret suffix
    (tmp_path / ".env").write_text(
        'PASSWORD="ab\\"escaped_secret_suffix_987654"\n',
        encoding="utf-8",
    )

    # 4. Quoted JSON key + punctuation in secret + long identifier + >100k nonmatching identifier
    long_key = ("A" * 170) + "_SECRET"
    (tmp_path / "settings.json").write_text(
        '{\n  "APP_WEBHOOK_SECRET": "x9K2mP7qR4tV8wZ3yB6nC5vF1gH0jL!@"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "long_id.py").write_text(
        "\n".join(
            [
                f'{long_key} = "pQ9!mX4@zK7#rL2$vN8%bT5^wY1&cJ"',
                ("secret" * 4000) + ";",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 5. Multiple secrets on a single line are all redacted in every finding on that line
    key1 = "sk-proj-" + "FirstKey11112222333344445555"
    key2 = "sk-proj-" + "SecondKey6666777788889999000"
    aws_k = "AKIA" + "1234567890FEDCBA"
    (tmp_path / "multi.ts").write_text(
        f'export const MULTI = ["{key1}", "{key2}", "{aws_k}"];\n',
        encoding="utf-8",
    )

    start = time.monotonic()
    files = walk_source_files(tmp_path)

    # 6. Path > 500 chars does not raise ValidationError or abort the scan
    deep_file = tmp_path / "deep_holder" / ".env"
    deep_file.parent.mkdir()
    deep_file.write_text('DEEP_TOKEN="deep_secret_token_999888777"\n', encoding="utf-8")
    deep_rel_path = ("nested/" * 80) + ".env"  # > 500 chars
    assert len(deep_rel_path) > 500
    files.append(
        ScannedFile(
            rel_path=deep_rel_path,
            abs_path=deep_file,
            size_bytes=deep_file.stat().st_size,
        )
    )

    findings = scan_secrets(files)
    elapsed = time.monotonic() - start
    assert elapsed < 2.0

    by_file: dict[str, list] = {}
    for item in findings:
        by_file.setdefault(item.file_path, []).append(item)

    assert ".env.defaults" in by_file
    assert ".env.schema" in by_file
    assert ".env.example" not in by_file
    assert deep_rel_path in by_file

    env_evidence = by_file[".env"][0].evidence_redacted or ""
    assert "escaped_secret_suffix_987654" not in env_evidence

    web_findings = by_file["web.ts"]
    assert len(web_findings) == 1
    assert "NEXT_PUBLIC_ADMIN_SECRET" in web_findings[0].title

    assert len(by_file["settings.json"]) == 1
    assert by_file["settings.json"][0].rule_id == "SEC_HIGH_ENTROPY_SECRET"
    assert "x9K2mP7qR4tV8wZ3yB6nC5vF1gH0jL!@" not in (
        by_file["settings.json"][0].evidence_redacted or ""
    )

    assert len(by_file["long_id.py"]) == 1
    assert len(by_file["long_id.py"][0].title) <= 200
    assert long_key in by_file["long_id.py"][0].description

    multi_findings = by_file["multi.ts"]
    assert len(multi_findings) == 2  # SEC_OPENAI_KEY and SEC_AWS_ACCESS_KEY
    for item in multi_findings:
        evidence = item.evidence_redacted or ""
        assert key1 not in evidence
        assert key2 not in evidence
        assert aws_k not in evidence


def test_scan_secrets_detects_client_passwords_tokens_and_multiline_json(tmp_path: Path) -> None:
    (tmp_path / ".env.client").write_text(
        "\n".join(
            [
                "VITE_PASSWORD=realClientPassword123",
                "NEXT_PUBLIC_DB_PASSWORD=dbPasswordValue456",
                "REACT_APP_PRIVATE_TOKEN=privateClientToken789",
                "NEXT_PUBLIC_PASSWORD_RESET_URL=https://prodvet.dev/reset-password",
                "NEXT_PUBLIC_TOKEN_ENDPOINT=https://auth.prodvet.dev/token",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "multiline.json").write_text(
        '{\n  "NEXT_PUBLIC_API_KEY":\n    "non_placeholder_token_987654321"\n}\n',
        encoding="utf-8",
    )

    findings = scan_secrets(walk_source_files(tmp_path))

    client_env_findings = [item for item in findings if item.rule_id == "SEC_NEXT_PUBLIC_SECRET"]
    titles = "\n".join(item.title for item in client_env_findings)

    assert "VITE_PASSWORD" in titles
    assert "NEXT_PUBLIC_DB_PASSWORD" in titles
    assert "REACT_APP_PRIVATE_TOKEN" in titles
    assert "NEXT_PUBLIC_API_KEY" in titles
    assert "PASSWORD_RESET_URL" not in titles
    assert "TOKEN_ENDPOINT" not in titles
    assert any(item.file_path == "multiline.json" for item in client_env_findings)
    for secret in ("realClientPassword123", "dbPasswordValue456", "privateClientToken789"):
        assert all(secret not in (item.evidence_redacted or "") for item in client_env_findings)
