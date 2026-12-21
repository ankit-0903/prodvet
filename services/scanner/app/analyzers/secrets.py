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

_MAX_TITLE_LENGTH = 200
_MAX_IDENTIFIER_LABEL = 48
_MAX_FILE_PATH_LENGTH = 4096

_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
_TEMPLATE_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
}

_DOTENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?:secret|token|key|password|passwd|pwd|auth|credential|dsn|database_url|db_url|private|salt|signing|webhook)",
    re.IGNORECASE,
)

# Matches any client-bundled env identifier; _is_sensitive_client_env_name filters safe/URL names.
_CLIENT_ENV_EXPOSURE_RE = re.compile(r"\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]+)\b")
_SAFE_CLIENT_ENV_MARKERS = ("PUBLISHABLE", "ANON_KEY", "PUBLIC_KEY")
_NON_SECRET_URL_SUFFIXES = ("_URL", "_URI", "_ENDPOINT", "_PATH", "_ROUTE", "_LINK", "_PAGE")
_NON_SECRET_META_SUFFIXES = (
    "_LABEL",
    "_TEXT",
    "_TITLE",
    "_PLACEHOLDER",
    "_ENABLED",
    "_DISABLED",
    "_HEADER",
    "_NAME",
    "_TIMEOUT",
    "_TTL",
    "_EXPIRY",
)
_SENSITIVE_CLIENT_FULL_MARKERS = (
    "DATABASE_URL",
    "DB_URL",
    "CONNECTION_URL",
    "SERVICE_ROLE",
    "PRIVATE_KEY",
    "CLIENT_SECRET",
    "JWT_SECRET",
    "SIGNING_KEY",
    "WEBHOOK_SECRET",
    "ACCESS_KEY",
    "API_KEY",
    "APIKEY",
    "ADMIN_KEY",
    "ADMIN_TOKEN",
    "SECRET_KEY",
)
_SENSITIVE_CLIENT_TOKENS = ("SECRET", "PASSWORD", "PASSWD", "PWD", "TOKEN", "CREDENTIAL", "PRIVATE")

# Linear-time LHS assignment matcher for bare identifiers or quoted JSON/object property keys.
_ASSIGNMENT_LHS_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(?:(["'])([A-Za-z_][A-Za-z0-9_-]*)\1|([A-Za-z_][A-Za-z0-9_]*))\s*[:=]\s*"""
)
_SENSITIVE_ASSIGNMENT_KEY_RE = re.compile(
    r"(?:api_?key|secret(?:_?key)?|private_?key|jwt_?secret|signing_?key|"
    r"client_?secret|encryption_?key|webhook_?secret|password|passwd|token)",
    re.IGNORECASE,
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


@dataclass(frozen=True, slots=True)
class _FindingDraft:
    rule_id: str
    severity: Severity
    title: str
    description: str
    line_number: int
    remediation: str


_SIGNATURE_RULES: tuple[SecretPatternRule, ...] = (
    SecretPatternRule(
        rule_id="SEC_PRIVATE_KEY",
        title="Private cryptographic key committed to repository",
        severity="critical",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[^\"'\r\n]*"
        ),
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


def _bounded_identifier(name: str, *, max_chars: int = _MAX_IDENTIFIER_LABEL) -> str:
    if len(name) <= max_chars:
        return name
    return f"{name[: max_chars - 3]}..."


def _bounded_title(title: str) -> str:
    if len(title) <= _MAX_TITLE_LENGTH:
        return title
    return f"{title[: _MAX_TITLE_LENGTH - 3]}..."


def _extract_quoted_value(
    text: str,
    start_idx: int,
    *,
    allow_unclosed: bool = False,
) -> tuple[str, str] | None:
    """Extract (raw_inner_slice, unescaped_value) from a quoted string starting at start_idx."""
    if start_idx >= len(text) or text[start_idx] not in {'"', "'", "`"}:
        return None

    quote = text[start_idx]
    escaped = False
    unescaped_chars: list[str] = []
    idx = start_idx + 1

    while idx < len(text):
        ch = text[idx]
        if escaped:
            unescaped_chars.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\":
            escaped = True
            idx += 1
            continue
        if ch == quote:
            return text[start_idx + 1 : idx], "".join(unescaped_chars)
        unescaped_chars.append(ch)
        idx += 1

    if allow_unclosed:
        return text[start_idx + 1 :], "".join(unescaped_chars)
    return None


def _extract_env_value(raw_rhs: str) -> tuple[str, str]:
    """Extract (raw_span_for_redaction, normalized_value) from a dotenv assignment RHS."""
    trimmed = raw_rhs.strip()
    if not trimmed:
        return "", ""

    if trimmed[0] in {'"', "'"}:
        extracted = _extract_quoted_value(trimmed, 0, allow_unclosed=True)
        if extracted is not None:
            raw_inner, unescaped = extracted
            return raw_inner, unescaped.strip()

    unquoted = re.split(r"\s+#", trimmed, maxsplit=1)[0].strip()
    return unquoted, strip_wrapping_quotes(unquoted)


def _has_diverse_entropy(candidate: str) -> bool:
    has_lower = any(ch.islower() for ch in candidate)
    has_upper = any(ch.isupper() for ch in candidate)
    has_digit = any(ch.isdigit() for ch in candidate)
    has_symbol = any(not ch.isalnum() and ch not in {"_", "-", "."} for ch in candidate)
    classes = sum((has_lower, has_upper, has_digit, has_symbol))
    return classes >= 2 and shannon_entropy(candidate) >= 3.6


def _scan_dotenv_line(
    rel_path: str,
    line_number: int,
    line: str,
) -> tuple[_FindingDraft | None, list[str]]:
    match = _DOTENV_LINE_RE.match(line)
    if not match:
        return None, []

    key_name = match.group(1)
    raw_span, value = _extract_env_value(match.group(2))
    if is_placeholder_value(value):
        return None, []

    is_sensitive_key = bool(_SENSITIVE_KEY_NAME_RE.search(key_name))
    is_prod_env = ".env.prod" in rel_path.lower() or PurePosixPath(rel_path).name == ".env"
    severity: Severity = "high" if (is_sensitive_key or is_prod_env) else "medium"
    label = _bounded_identifier(key_name)

    draft = _FindingDraft(
        rule_id="SEC_DOTENV_COMMITTED",
        severity=severity,
        title=_bounded_title(f"Committed environment secret/config value for {label}"),
        description=(
            f"{rel_path} is tracked in Git with a populated value for {key_name}. "
            "Committed .env files expose secrets to anyone with repository access."
        ),
        line_number=line_number,
        remediation=(
            f"Remove {rel_path} from Git tracking, add .env* to .gitignore (except .env.example "
            "with empty/placeholder values), and rotate any exposed credentials."
        ),
    )
    return draft, [s for s in (raw_span, value) if s]


def _scan_signature_rules(
    line_number: int,
    line: str,
) -> tuple[list[_FindingDraft], list[str]]:
    drafts: list[_FindingDraft] = []
    matched_secrets: list[str] = []

    for rule in _SIGNATURE_RULES:
        rule_secrets: list[str] = []
        for match in rule.pattern.finditer(line):
            secret_value = match.group(rule.secret_group)
            if rule.rule_id == "SEC_DB_CREDENTIALS_URI" and is_placeholder_value(secret_value):
                continue
            rule_secrets.append(secret_value)

        if not rule_secrets:
            continue

        matched_secrets.extend(rule_secrets)
        drafts.append(
            _FindingDraft(
                rule_id=rule.rule_id,
                severity=rule.severity,
                title=_bounded_title(rule.title),
                description=rule.description,
                line_number=line_number,
                remediation=rule.remediation,
            )
        )

    return drafts, matched_secrets


def _extract_inline_rhs_value(line: str, var_end: int) -> tuple[bool, str, str]:
    """Check if var_name at var_end is an assignment/property RHS and extract its literal value."""
    tail = line[var_end:]
    quote_after_var = tail.startswith(('"', "'"))
    after_key = tail[1:] if quote_after_var else tail
    assign_match = re.match(r"^\s*[:=]\s*", after_key)
    if not assign_match:
        return False, "", ""

    rhs = after_key[assign_match.end() :].strip()
    if not rhs:
        return False, "", ""

    if rhs[0] in {'"', "'", "`"}:
        extracted = _extract_quoted_value(rhs, 0)
        if extracted is None:
            return True, rhs, rhs
        raw_inner, unescaped = extracted
        return True, raw_inner, unescaped.strip()

    token = re.split(r"[\s,;}\]]+", rhs, maxsplit=1)[0]
    if token.lower() in {"null", "undefined", "none", "true", "false"}:
        return True, "", token
    return False, "", ""


def _is_sensitive_client_env_name(var_name: str) -> bool:
    upper_name = var_name.upper()
    if any(marker in upper_name for marker in _SAFE_CLIENT_ENV_MARKERS):
        return False
    if any(marker in upper_name for marker in _SENSITIVE_CLIENT_FULL_MARKERS):
        return True
    if upper_name.endswith(_NON_SECRET_URL_SUFFIXES) or upper_name.endswith(
        _NON_SECRET_META_SUFFIXES
    ):
        return False

    _, _, suffix = upper_name.partition("_")
    if upper_name.startswith("NEXT_PUBLIC_"):
        suffix = upper_name[len("NEXT_PUBLIC_") :]
    elif upper_name.startswith("REACT_APP_"):
        suffix = upper_name[len("REACT_APP_") :]
    elif upper_name.startswith("VITE_"):
        suffix = upper_name[len("VITE_") :]

    parts = set(suffix.split("_"))
    return any(tok in parts for tok in _SENSITIVE_CLIENT_TOKENS) or any(
        suffix.endswith(f"_{tok}") or suffix == tok for tok in _SENSITIVE_CLIENT_TOKENS
    )


def _scan_client_env_exposure(
    line_number: int,
    line: str,
) -> tuple[list[_FindingDraft], list[str]]:
    drafts: list[_FindingDraft] = []
    secrets_to_mask: list[str] = []
    env_match = _DOTENV_LINE_RE.match(line)

    for match in _CLIENT_ENV_EXPOSURE_RE.finditer(line):
        var_name = match.group(1)
        if not _is_sensitive_client_env_name(var_name):
            continue

        if env_match and env_match.group(1) == var_name:
            raw_span, val = _extract_env_value(env_match.group(2))
            if is_placeholder_value(val):
                continue
            secrets_to_mask.extend(s for s in (raw_span, val) if s)
        else:
            is_literal_assign, raw_span, val = _extract_inline_rhs_value(line, match.end(1))
            if is_literal_assign:
                if is_placeholder_value(val):
                    continue
                secrets_to_mask.extend(s for s in (raw_span, val) if s)

        label = _bounded_identifier(var_name)
        drafts.append(
            _FindingDraft(
                rule_id="SEC_NEXT_PUBLIC_SECRET",
                severity="high",
                title=_bounded_title(f"Client-exposed secret environment variable {label}"),
                description=(
                    f"{var_name} uses a public frontend prefix (NEXT_PUBLIC_/VITE_/REACT_APP_), "
                    "which inlines the value into browser-accessible JavaScript bundles."
                ),
                line_number=line_number,
                remediation=(
                    f"Rename {var_name} without the public prefix and access it strictly inside "
                    "server-side API routes, Server Components, or backend services."
                ),
            )
        )

    return drafts, secrets_to_mask


def _scan_high_entropy_assignment(
    line_number: int,
    line: str,
    already_masked: list[str],
) -> tuple[list[_FindingDraft], list[str]]:
    if "=" not in line and ":" not in line:
        return [], []

    drafts: list[_FindingDraft] = []
    secrets_to_mask: list[str] = []

    for match in _ASSIGNMENT_LHS_RE.finditer(line):
        key_name = match.group(2) or match.group(3)
        if not key_name or not _SENSITIVE_ASSIGNMENT_KEY_RE.search(key_name):
            continue

        extracted = _extract_quoted_value(line, match.end())
        if extracted is None:
            continue

        raw_inner, literal = extracted
        literal_clean = literal.strip()
        if len(literal_clean) < 20:
            continue
        if is_placeholder_value(literal_clean) or looks_like_non_secret_literal(literal_clean):
            continue
        if not _has_diverse_entropy(literal_clean):
            continue

        secrets_to_mask.extend(s for s in (raw_inner, literal_clean) if s)
        if any(s in literal_clean or literal_clean in s for s in already_masked):
            continue

        label = _bounded_identifier(key_name)
        drafts.append(
            _FindingDraft(
                rule_id="SEC_HIGH_ENTROPY_SECRET",
                severity="high",
                title=_bounded_title(f"High-entropy credential literal assigned to {label}"),
                description=(
                    f"A high-entropy string literal is assigned to secret-like identifier "
                    f"{key_name}."
                ),
                line_number=line_number,
                remediation=(
                    "Replace the hardcoded secret with a runtime environment lookup and rotate the "
                    "exposed credential."
                ),
            )
        )

    return drafts, secrets_to_mask


def scan_secrets(files: list[ScannedFile]) -> list[FindingCreate]:
    """Scan source and config files for secrets, committed .env leaks, and client exposures."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()

    for scanned_file in files:
        rel_path = scanned_file.rel_path
        if len(rel_path) > _MAX_FILE_PATH_LENGTH:
            continue

        try:
            content = scanned_file.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        committed_dotenv = is_committed_dotenv(rel_path)
        template_dotenv = is_dotenv_template(rel_path)

        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue

            line_drafts: list[_FindingDraft] = []
            line_secrets: list[str] = []

            sig_drafts, sig_secrets = _scan_signature_rules(line_number, line)
            line_drafts.extend(sig_drafts)
            line_secrets.extend(sig_secrets)

            client_drafts, client_secrets = _scan_client_env_exposure(line_number, line)
            line_drafts.extend(client_drafts)
            line_secrets.extend(client_secrets)

            if committed_dotenv:
                dotenv_draft, dotenv_secrets = _scan_dotenv_line(rel_path, line_number, line)
                if dotenv_draft is not None:
                    line_drafts.append(dotenv_draft)
                    line_secrets.extend(dotenv_secrets)
            elif not template_dotenv:
                entropy_drafts, entropy_secrets = _scan_high_entropy_assignment(
                    line_number, line, sig_secrets
                )
                line_drafts.extend(entropy_drafts)
                line_secrets.extend(entropy_secrets)

            if not line_drafts:
                continue

            evidence = redact_line_snippet(line, line_secrets)
            for draft in line_drafts:
                dedupe_key = (draft.rule_id, rel_path, draft.line_number)
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)
                findings.append(
                    FindingCreate(
                        rule_id=draft.rule_id,
                        category="secrets",
                        severity=draft.severity,
                        title=draft.title,
                        description=draft.description,
                        file_path=rel_path,
                        line_number=draft.line_number,
                        evidence_redacted=evidence,
                        remediation=draft.remediation,
                    )
                )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
