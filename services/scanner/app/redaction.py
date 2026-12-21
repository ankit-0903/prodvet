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


def redact_line_snippet(
    line: str,
    secrets: Iterable[str] = (),
    *,
    max_length: int = 240,
) -> str:
    """Redact all provided secret substrings from a source line and bound its length."""
    masked = line.strip()
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        masked = masked.replace(secret, redact_secret(secret))

    if len(masked) > max_length:
        masked = f"{masked[: max_length - 3]}..."
    return masked
