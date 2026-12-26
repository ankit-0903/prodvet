import math
import re
from collections import Counter
from collections.abc import Iterable

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TEMPLATE_VAR_RE = re.compile(r"^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})$")
_PLACEHOLDER_VALUES = {
    "changeme",
    "change-me",
    "change_me",
    "dummy",
    "example",
    "fake",
    "fixme",
    "none",
    "null",
    "placeholder",
    "redacted",
    "replace-me",
    "replace_me",
    "sample",
    "secret",
    "todo",
    "undefined",
    "xxx",
    "xxxx",
}
_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "my_",
    "example_",
    "example-",
    "sample_",
    "sample-",
    "dummy_",
    "dummy-",
    "fake_",
    "fake-",
    "replace_with",
    "replace-with",
    "insert_",
    "insert-",
    "put_",
)


def shannon_entropy(value: str) -> float:
    """Calculate the Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def strip_wrapping_quotes(value: str) -> str:
    """Remove matching single, double, or backtick quotes around a literal value."""
    trimmed = value.strip()
    if len(trimmed) >= 2 and trimmed[0] == trimmed[-1] and trimmed[0] in {'"', "'", "`"}:
        return trimmed[1:-1].strip()
    return trimmed


def is_placeholder_value(raw_value: str) -> bool:
    """Return True if raw_value is empty or clearly a non-secret placeholder."""
    value = strip_wrapping_quotes(raw_value)
    if not value:
        return True
    if _TEMPLATE_VAR_RE.match(value):
        return True
    if set(value) <= {"*", "x", "X", "•", "."}:
        return True

    lowered = value.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    return lowered.startswith(_PLACEHOLDER_PREFIXES)


def looks_like_non_secret_literal(raw_value: str) -> bool:
    """Return True for URLs without credentials, UUIDs, file paths, or multi-word prose."""
    value = strip_wrapping_quotes(raw_value)
    if not value or any(ch.isspace() for ch in value):
        return True
    if _UUID_RE.match(value):
        return True
    if value.lower().startswith(("http://", "https://")) and "@" not in value:
        return True
    return False


def redact_secret(
    secret: str,
    *,
    visible_prefix: int = 4,
    visible_suffix: int = 4,
) -> str:
    """Mask a secret so at most a small non-sensitive prefix/suffix remains visible."""
    cleaned = secret.strip()
    if not cleaned or len(cleaned) <= 8:
        return "[REDACTED]"
    if len(cleaned) <= 12:
        return f"{cleaned[:2]}••••{cleaned[-2:]}"

    prefix = max(1, min(visible_prefix, len(cleaned) // 4))
    suffix = max(1, min(visible_suffix, len(cleaned) // 4))
    return f"{cleaned[:prefix]}••••{cleaned[-suffix:]}"


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PEM_MARKER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)


def redact_line_snippet(
    line: str,
    secrets: Iterable[str] = (),
    *,
    max_length: int = 240,
    full_mask: bool = False,
) -> str:
    """Redact all provided secret substrings from a source line and bound its length."""
    masked = line.strip()
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        replacement = "[REDACTED]" if full_mask else redact_secret(secret)
        masked = masked.replace(secret, replacement)

    if len(masked) > max_length:
        masked = f"{masked[: max_length - 3]}..."
    return masked


_EMBEDDED_URI_PASS_RE = re.compile(
    r"\b(?:https?|git\+https?|ssh|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://"
    r"[^/\s:@\"'<>]+:([^/\s@\"'<>]+)@[^/\s\"'<>]+"
)
_INLINE_AUTH_RE = re.compile(r"\b(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{12,})", re.IGNORECASE)
_COMMON_SECRET_TOKEN_RE = re.compile(
    r"\b("
    r"sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"
    r"|sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|xox(?:b|p|a|r|s)-[A-Za-z0-9-]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r")\b"
)
_GENERIC_ASSIGNMENT_LHS_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(?:(["'])([A-Za-z_][A-Za-z0-9_-]*)\1|([A-Za-z_][A-Za-z0-9_]*))\s*[:=]\s*"""
)
_GENERIC_SECRET_KEY_RE = re.compile(
    r"(?:api_?key|secret|password|passwd|pwd|private_?key|signing_?key|token)",
    re.IGNORECASE,
)


def _is_redacted_marker(value: str) -> bool:
    return (
        value.startswith("[REDACTED") or "••••" in value or "\\u2022\\u2022\\u2022\\u2022" in value
    )


def _extract_generic_assigned_secrets(
    line: str,
    *,
    allow_dotted: bool = False,
) -> list[str]:
    if "=" not in line and ":" not in line:
        return []
    found: list[str] = []
    for match in _GENERIC_ASSIGNMENT_LHS_RE.finditer(line):
        key_name = match.group(2) or match.group(3)
        if not key_name or not _GENERIC_SECRET_KEY_RE.search(key_name):
            continue
        rhs = line[match.end() :].lstrip()
        if not rhs or _is_redacted_marker(rhs):
            continue
        if rhs[0] in {'"', "'", "`"}:
            quote = rhs[0]
            escaped = False
            chars: list[str] = []
            idx = 1
            while idx < len(rhs):
                ch = rhs[idx]
                if escaped:
                    chars.append(ch)
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    raw_span = rhs[1:idx]
                    val = "".join(chars).strip()
                    if val and not _is_redacted_marker(val) and not is_placeholder_value(val):
                        found.extend([raw_span, val])
                    break
                else:
                    chars.append(ch)
                idx += 1
        else:
            tok = re.split(r"[\s,;}\]]+", rhs, maxsplit=1)[0]
            cleaned_tok = tok.strip("\"'\\")
            if (
                cleaned_tok
                and not _is_redacted_marker(cleaned_tok)
                and not is_placeholder_value(cleaned_tok)
                and cleaned_tok.lower() not in {"true", "false"}
                and (allow_dotted or "." not in cleaned_tok)
                and "(" not in cleaned_tok
                and not cleaned_tok.startswith("$")
            ):
                found.append(cleaned_tok)
    return found


def sanitize_evidence_line(
    line: str,
    extra_secrets: Iterable[str] = (),
    *,
    max_length: int = 240,
    full_mask: bool = False,
    allow_dotted: bool = False,
) -> str:
    """Detect common credentials/URI passwords in an evidence line and redact before truncating."""
    discovered: list[str] = list(extra_secrets)
    for pattern in (_EMBEDDED_URI_PASS_RE, _INLINE_AUTH_RE, _COMMON_SECRET_TOKEN_RE):
        for match in pattern.finditer(line):
            discovered.append(match.group(1))
    discovered.extend(_extract_generic_assigned_secrets(line, allow_dotted=allow_dotted))
    return redact_line_snippet(
        line,
        discovered,
        max_length=max_length,
        full_mask=full_mask,
    )


def sanitize_prompt_text(
    text: str,
    extra_secrets: Iterable[str] = (),
    *,
    max_length: int = 2000,
) -> str:
    """Scrub multi-line prompt content for secrets, PEM private keys, URIs, and emails."""
    if not text:
        return ""

    extras = [s for s in extra_secrets if s]
    scrubbed = _PEM_PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY BLOCK]", text)

    sanitized_lines: list[str] = []
    for raw_line in scrubbed.splitlines():
        if _PEM_MARKER_RE.search(raw_line):
            sanitized_lines.append("[REDACTED PRIVATE KEY LINE]")
            continue
        clean_line = sanitize_evidence_line(
            raw_line,
            extras,
            max_length=max_length,
            full_mask=True,
            allow_dotted=True,
        )
        clean_line = _EMAIL_RE.sub("[REDACTED EMAIL]", clean_line)
        sanitized_lines.append(clean_line)

    combined = "\n".join(sanitized_lines).strip()
    if len(combined) > max_length:
        return f"{combined[: max_length - 3]}..."
    return combined


def contains_unredacted_secret(text: str) -> bool:
    """Return True if outbound prompt text still contains a recognizable secret pattern."""
    if not text:
        return False
    if _PEM_MARKER_RE.search(text) or _COMMON_SECRET_TOKEN_RE.search(text):
        return True

    for match in _EMBEDDED_URI_PASS_RE.finditer(text):
        password = match.group(1)
        if (
            password != "[REDACTED]"
            and "••••" not in password
            and not is_placeholder_value(password)
        ):
            return True

    for match in _INLINE_AUTH_RE.finditer(text):
        token = match.group(1)
        if token != "[REDACTED]" and "••••" not in token and not is_placeholder_value(token):
            return True

    for raw_line in text.splitlines():
        if _extract_generic_assigned_secrets(raw_line, allow_dotted=True):
            return True

    return False
