import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from app.redaction import (
    is_placeholder_value,
    looks_like_non_secret_literal,
    redact_line_snippet,
    shannon_entropy,
    strip_wrapping_quotes,
)
from app.schemas import FindingCreate, Severity
from app.walker import ScannedFile

_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".schema")
_TEMPLATE_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.defaults",
    ".env.schema",
}

_DOTENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?:secret|token|key|password|passwd|pwd|auth|credential|dsn|database_url|db_url|private|salt|signing|webhook)",
    re.IGNORECASE,
)

# Matches client-bundled env prefixes exposing sensitive server credentials in Next.js / Vite / CRA.
_CLIENT_ENV_EXPOSURE_RE = re.compile(
    r"\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*?(?:"
    r"SECRET|PRIVATE_KEY|SERVICE_ROLE|DATABASE_URL|DB_URL|JWT_SECRET|"
    r"SIGNING_KEY|ACCESS_KEY|CLIENT_SECRET|WEBHOOK_SECRET|ADMIN_KEY|ADMIN_TOKEN|"
    r"OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET|API_KEY|API_TOKEN|AUTH_TOKEN"
    r")[A-Z0-9_]*)\b"
)
_SAFE_CLIENT_ENV_MARKERS = ("PUBLISHABLE", "ANON_KEY", "PUBLIC_KEY", "APP_URL", "API_URL")

_SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_]*(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|
    refresh_?token|private_?key|jwt_?secret|signing_?key|client_?secret|
    encryption_?key|webhook_?secret|password|passwd))[A-Za-z0-9_]*\b
    \s*[:=]\s*
    (["'`])([A-Za-z0-9+/=._-]{20,})\2
    """
)


@dataclass(frozen=True, slots=True)
class SecretPatternRule:
    """Declarative pattern rule for detecting a known credential or key signature."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    remediation: str
    secret_group: int = 0


_SIGNATURE_RULES: tuple[SecretPatternRule, ...] = (
    SecretPatternRule(
        rule_id="SEC_PRIVATE_KEY",
        title="Private cryptographic key committed to repository",
        severity="critical",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        description="A PEM or OpenSSH private key block was found in version-controlled source.",
        remediation=(
            "Remove the private key from Git history, revoke/rotate the key pair, and load it "
            "at runtime from a secrets manager or server environment variable."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_OPENAI_KEY",
        title="Hardcoded OpenAI API key detected",
        severity="critical",
        pattern=re.compile(r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\b"),
        description="An OpenAI secret API key appears directly in repository source or config.",
        remediation=(
            "Revoke this API key in the OpenAI dashboard immediately and inject a new key via "
            "server-side environment variables."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_ANTHROPIC_KEY",
        title="Hardcoded Anthropic API key detected",
        severity="critical",
        pattern=re.compile(r"\b(sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,})\b"),
        description="An Anthropic API key appears directly in repository source or config.",
        remediation=(
            "Revoke the key in the Anthropic Console immediately and configure credentials via "
            "server-only environment variables."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_AWS_ACCESS_KEY",
        title="Hardcoded AWS access key ID detected",
        severity="critical",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        description="An AWS IAM access key ID was detected in repository files.",
        remediation=(
            "Rotate or deactivate the IAM access key in AWS IAM and migrate workloads to IAM "
            "roles or temporary STS credentials."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_GITHUB_TOKEN",
        title="Hardcoded GitHub personal or app access token detected",
        severity="critical",
        pattern=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        description="A GitHub access token was detected in repository files.",
        remediation=(
            "Revoke the exposed GitHub token in Developer Settings immediately and use GitHub "
            "OAuth or scoped environment secrets at runtime."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_STRIPE_SECRET_KEY",
        title="Hardcoded Stripe live secret key detected",
        severity="critical",
        pattern=re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b"),
        description="A live Stripe secret or restricted key was detected in repository files.",
        remediation=(
            "Roll the Stripe API key in the Stripe Dashboard immediately and store it only in "
            "server-side runtime configuration."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_SLACK_TOKEN",
        title="Hardcoded Slack token detected",
        severity="high",
        pattern=re.compile(r"\b(xox(?:b|p|a|r|s)-[A-Za-z0-9-]{16,})\b"),
        description="A Slack bot, user, or app token was detected in repository files.",
        remediation=(
            "Revoke the Slack token in your Slack App settings and move it to secure runtime "
            "environment configuration."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_GOOGLE_API_KEY",
        title="Hardcoded Google API key detected",
        severity="high",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        description="A Google Cloud / Gemini API key was detected in repository files.",
        remediation=(
            "Regenerate the API key in Google Cloud Console, apply strict API/referrer "
            "restrictions, and store it outside version control."
        ),
    ),
    SecretPatternRule(
        rule_id="SEC_DB_CREDENTIALS_URI",
        title="Database connection URI with embedded password",
        severity="critical",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://"
            r"[^/\s:@\"'<>]+:([^/\s@\"'<>]+)@[^/\s\"'<>]+"
        ),
        description="A database or broker URI contains an inline password.",
        remediation=(
            "Rotate database credentials and supply connection strings via runtime environment "
            "variables rather than committing credentials."
        ),
        secret_group=1,
    ),
)


def is_dotenv_template(rel_path: str) -> bool:
    """Return True for safe template dotenv files such as .env.example or .env.sample."""
    name = PurePosixPath(rel_path).name.lower()
    if name in _TEMPLATE_NAMES:
        return True
    return name.startswith(".env") and name.endswith(_TEMPLATE_SUFFIXES)


def is_committed_dotenv(rel_path: str) -> bool:
    """Return True for real committed dotenv files excluding safe templates."""
    name = PurePosixPath(rel_path).name.lower()
    return (name == ".env" or name.startswith(".env.")) and not is_dotenv_template(rel_path)


def _strip_inline_env_comment(raw_value: str) -> str:
    trimmed = raw_value.strip()
    if not trimmed:
        return ""
    if trimmed[0] in {'"', "'"}:
        quote = trimmed[0]
        closing = trimmed.find(quote, 1)
        if closing != -1:
            return trimmed[: closing + 1]
    return re.split(r"\s+#", trimmed, maxsplit=1)[0].strip()


def _has_diverse_entropy(candidate: str) -> bool:
    has_lower = any(ch.islower() for ch in candidate)
    has_upper = any(ch.isupper() for ch in candidate)
    has_digit = any(ch.isdigit() for ch in candidate)
    classes = sum((has_lower, has_upper, has_digit))
    return classes >= 2 and shannon_entropy(candidate) >= 3.6


def _scan_dotenv_line(
    rel_path: str,
    line_number: int,
    line: str,
) -> FindingCreate | None:
    match = _DOTENV_LINE_RE.match(line)
    if not match:
        return None

    key_name = match.group(1)
    raw_value = _strip_inline_env_comment(match.group(2))
    value = strip_wrapping_quotes(raw_value)
    if is_placeholder_value(value):
        return None

    is_sensitive_key = bool(_SENSITIVE_KEY_NAME_RE.search(key_name))
    is_prod_env = ".env.prod" in rel_path.lower() or PurePosixPath(rel_path).name == ".env"
    severity: Severity = "high" if (is_sensitive_key or is_prod_env) else "medium"

    return FindingCreate(
        rule_id="SEC_DOTENV_COMMITTED",
        category="secrets",
        severity=severity,
        title=f"Committed environment secret/config value for {key_name}",
        description=(
            f"{rel_path} is tracked in Git with a populated value for {key_name}. "
            "Committed .env files expose secrets to anyone with repository access."
        ),
        file_path=rel_path,
        line_number=line_number,
        evidence_redacted=redact_line_snippet(line, [value]),
        remediation=(
            f"Remove {rel_path} from Git tracking, add .env* to .gitignore (except .env.example "
            "with empty/placeholder values), and rotate any exposed credentials."
        ),
    )


def _scan_signature_rules(
    rel_path: str,
    line_number: int,
    line: str,
) -> list[FindingCreate]:
    found: list[FindingCreate] = []
    for rule in _SIGNATURE_RULES:
        for match in rule.pattern.finditer(line):
            secret_value = match.group(rule.secret_group)
            if rule.rule_id == "SEC_DB_CREDENTIALS_URI" and is_placeholder_value(secret_value):
                continue
            found.append(
                FindingCreate(
                    rule_id=rule.rule_id,
                    category="secrets",
                    severity=rule.severity,
                    title=rule.title,
                    description=rule.description,
                    file_path=rel_path,
                    line_number=line_number,
                    evidence_redacted=redact_line_snippet(line, [secret_value]),
                    remediation=rule.remediation,
                )
            )
            break
    return found


def _scan_client_env_exposure(
    rel_path: str,
    line_number: int,
    line: str,
) -> FindingCreate | None:
    match = _CLIENT_ENV_EXPOSURE_RE.search(line)
    if not match:
        return None

    var_name = match.group(1)
    upper_name = var_name.upper()
    if any(marker in upper_name for marker in _SAFE_CLIENT_ENV_MARKERS):
        return None

    secrets_to_mask: list[str] = []
    env_match = _DOTENV_LINE_RE.match(line)
    if env_match and env_match.group(1) == var_name:
        val = strip_wrapping_quotes(_strip_inline_env_comment(env_match.group(2)))
        if val and not is_placeholder_value(val):
            secrets_to_mask.append(val)
    else:
        inline_assign = re.search(
            rf"\b{re.escape(var_name)}\b\s*[:=]\s*([\"'`])(.+?)\1",
            line,
        )
        if inline_assign:
            val = inline_assign.group(2).strip()
            if val and not is_placeholder_value(val):
                secrets_to_mask.append(val)

    return FindingCreate(
        rule_id="SEC_NEXT_PUBLIC_SECRET",
        category="secrets",
        severity="high",
        title=f"Client-exposed secret environment variable {var_name}",
        description=(
            f"{var_name} uses a public frontend prefix (NEXT_PUBLIC_/VITE_/REACT_APP_), which "
            "inlines the value into browser-accessible JavaScript bundles."
        ),
        file_path=rel_path,
        line_number=line_number,
        evidence_redacted=redact_line_snippet(line, secrets_to_mask),
        remediation=(
            f"Rename {var_name} without the public prefix and access it strictly inside "
            "server-side API routes, Server Components, or backend services."
        ),
    )


def _scan_high_entropy_assignment(
    rel_path: str,
    line_number: int,
    line: str,
) -> FindingCreate | None:
    for match in _SECRET_ASSIGNMENT_RE.finditer(line):
        key_name = match.group(1)
        literal = match.group(3)
        if is_placeholder_value(literal) or looks_like_non_secret_literal(literal):
            continue
        if not _has_diverse_entropy(literal):
            continue

        return FindingCreate(
            rule_id="SEC_HIGH_ENTROPY_SECRET",
            category="secrets",
            severity="high",
            title=f"High-entropy credential literal assigned to {key_name}",
            description=(
                f"A high-entropy string literal is assigned to secret-like identifier {key_name}."
            ),
            file_path=rel_path,
            line_number=line_number,
            evidence_redacted=redact_line_snippet(line, [literal]),
            remediation=(
                "Replace the hardcoded secret with a runtime environment lookup and rotate the "
                "exposed credential."
            ),
        )
    return None


def scan_secrets(files: list[ScannedFile]) -> list[FindingCreate]:
    """Scan source and config files for secrets, committed .env leaks, and client exposures."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()

    def _add(finding: FindingCreate | None) -> None:
        if finding is None:
            return
        dedupe_key = (finding.rule_id, finding.file_path, finding.line_number)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        findings.append(finding)

    for scanned_file in files:
        try:
            content = scanned_file.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_path = scanned_file.rel_path
        committed_dotenv = is_committed_dotenv(rel_path)
        template_dotenv = is_dotenv_template(rel_path)

        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue

            signature_findings = _scan_signature_rules(rel_path, line_number, line)
            for item in signature_findings:
                _add(item)

            _add(_scan_client_env_exposure(rel_path, line_number, line))

            if committed_dotenv:
                _add(_scan_dotenv_line(rel_path, line_number, line))
            elif not template_dotenv and not signature_findings:
                _add(_scan_high_entropy_assignment(rel_path, line_number, line))

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
