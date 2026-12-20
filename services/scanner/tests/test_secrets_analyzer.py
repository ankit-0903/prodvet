from pathlib import Path

from app.analyzers.secrets import scan_secrets
from app.redaction import is_placeholder_value, redact_line_snippet, redact_secret, shannon_entropy
from app.walker import walk_source_files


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
