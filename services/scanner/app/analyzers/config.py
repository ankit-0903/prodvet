import ast
import re
from pathlib import PurePosixPath

from app.redaction import sanitize_evidence_line
from app.schemas import FindingCreate, Severity
from app.walker import ScannedFile

_MAX_FILE_PATH_LENGTH = 4096

_CONFIG_CODE_EXTENSIONS = {
    ".cjs",
    ".conf",
    ".cfg",
    ".cts",
    ".ini",
    ".js",
    ".json",
    ".jsx",
    ".mjs",
    ".mts",
    ".py",
    ".toml",
    ".ts",
    ".tsx",
    ".yaml",
    ".yml",
}
_SKIPPED_FILENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
}
_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")

_CORS_HEADER_WILDCARD_RE = re.compile(
    r"(?:Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*[\"']|Access-Control-Allow-Origin\s*:\s*\*|"
    r"add_header\s+Access-Control-Allow-Origin\s+[\"']?\*[\"']?)"
)
_CORS_JS_CALL_RE = re.compile(r"\bcors\s*\(")
_CORS_ORIGIN_WILDCARD_RE = re.compile(
    r"\borigin\s*:\s*(?:[\"']\*[\"']|\[\s*[\"']\*[\"']\s*\]|true\b)",
    re.DOTALL,
)
_CORS_CREDENTIALS_RE = re.compile(
    r"(?:"
    r"\b(?:allow_)?credentials\s*[:=]\s*(?:true|True|[\"']true[\"'])"
    r"|Access-Control-Allow-Credentials[\"']?\s*[:=]\s*[\"']true[\"']"
    r"|Access-Control-Allow-Credentials\s*:\s*true\b"
    r")"
)
_BARE_EXPRESS_CORS_RE = re.compile(r"\.use\(\s*cors\(\s*\)\s*\)")

_TLS_DISABLE_RE = re.compile(
    r"(?:"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?0[\"']?"
    r"|\brejectUnauthorized\s*:\s*false\b"
    r"|\bssl\._create_unverified_context\b"
    r"|\bssl\.CERT_NONE\b"
    r")"
)
_ENV_DEBUG_TRUE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:DEBUG|FLASK_DEBUG|DJANGO_DEBUG|NEXT_PUBLIC_DEBUG)\s*=\s*(?:1|true|yes)\s*(?:#.*)?$",
    re.IGNORECASE,
)

_COOKIE_HTTPONLY_FALSE_RE = re.compile(r"\b(?:httpOnly\s*:\s*false|httponly\s*=\s*False)\b")
_COOKIE_SECURE_FALSE_RE = re.compile(r"\b(?:secure\s*:\s*false|secure\s*=\s*False)\b")
_COOKIE_CONTEXT_RE = re.compile(
    r"\b(?:cookie|cookies|session|set_cookie|res\.cookie|COOKIE_OPTIONS)\b", re.IGNORECASE
)

_NEXT_BUILD_BYPASS_RE = re.compile(r"\b(?:ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b")
_NEXT_DANGEROUS_SVG_RE = re.compile(r"\bdangerouslyAllowSVG\s*:\s*true\b")
_NEXT_CSP_RE = re.compile(r"\bcontentSecurityPolicy\s*:")

_EXPRESS_APP_RE = re.compile(r"\bexpress\(\s*\)")
_EXPRESS_HELMET_RE = re.compile(r"\bhelmet\b")


def _is_scannable_config_target(rel_path: str) -> tuple[bool, bool, bool]:
    """Return (should_scan, is_dotenv, is_python) for rel_path."""
    posix = PurePosixPath(rel_path)
    name_lower = posix.name.lower()
    if name_lower in _SKIPPED_FILENAMES:
        return False, False, False

    if name_lower == ".env" or name_lower.startswith(".env."):
        if name_lower.endswith(_ENV_TEMPLATE_SUFFIXES):
            return False, False, False
        return True, True, False

    suffix = posix.suffix.lower()
    if suffix not in _CONFIG_CODE_EXTENSIONS:
        return False, False, False
    return True, False, suffix == ".py"


def _is_test_file(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    lower_parts = {part.lower() for part in posix.parts[:-1]}
    if lower_parts & {"tests", "test", "__tests__", "spec"}:
        return True
    name_lower = posix.name.lower()
    return ".test." in name_lower or ".spec." in name_lower or name_lower.startswith("test_")


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return not stripped or stripped.startswith(("#", "//", "/*", "*"))


def _window_text(lines: list[str], index: int, radius: int = 4) -> str:
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(lines[start:end])


def _extract_balanced_call_block(
    lines: list[str],
    start_idx: int,
    open_char: str = "(",
    close_char: str = ")",
    max_lines: int = 40,
) -> tuple[str, int]:
    """Extract a balanced delimiter block starting at start_idx, returning (block_text, end_idx)."""
    depth = 0
    seen_open = False
    collected: list[str] = []
    end_idx = min(len(lines), start_idx + max_lines)

    for idx in range(start_idx, end_idx):
        line = lines[idx]
        collected.append(line)
        for ch in line:
            if ch == open_char:
                depth += 1
                seen_open = True
            elif ch == close_char and seen_open:
                depth -= 1
                if depth <= 0:
                    return "\n".join(collected), idx
    return "\n".join(collected), end_idx - 1


def _ast_const_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _ast_contains_wildcard(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value == "*":
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(isinstance(elt, ast.Constant) and elt.value == "*" for elt in node.elts)
    return False


def _audit_python_ast(
    content: str,
    rel_path: str,
    lines: list[str],
    is_test: bool,
    add_finding: callable,  # type: ignore[valid-type]
) -> None:
    """Inspect Python AST for multiline CORS, TLS verify=False, and debug=True settings."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, RecursionError, ValueError):
        return

    cors_allow_all_lines: list[int] = []
    django_cors_creds = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if target.id == "DEBUG" and _ast_const_bool(node.value) is True and not is_test:
                        line_txt = lines[node.lineno - 1] if node.lineno <= len(lines) else ""
                        add_finding(
                            rule_id="CFG_DEBUG_ENABLED",
                            severity="high",
                            title="Application debug mode hardcoded or enabled",
                            description=(
                                "Running with DEBUG/reload enabled exposes stack traces, "
                                "interactive debuggers, or internal configuration details."
                            ),
                            file_path=rel_path,
                            line_number=node.lineno,
                            line=line_txt,
                            remediation=(
                                "Default debug mode to False/off and enable it strictly in local "
                                "development via environment configuration."
                            ),
                        )
                    elif (
                        target.id in {"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"}
                        and _ast_const_bool(node.value) is True
                    ):
                        cors_allow_all_lines.append(node.lineno)
                    elif (
                        target.id == "CORS_ALLOW_CREDENTIALS"
                        and _ast_const_bool(node.value) is True
                    ):
                        django_cors_creds = True

        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

            # Debug flags in app.run(..., debug=True) or uvicorn.run(..., reload=True)
            if (
                not is_test
                and func_name == "run"
                and (
                    _ast_const_bool(kw_map.get("debug", ast.Constant(False))) is True
                    or _ast_const_bool(kw_map.get("reload", ast.Constant(False))) is True
                )
            ):
                arg_node = kw_map.get("debug") or kw_map.get("reload") or node
                ln = getattr(arg_node, "lineno", node.lineno)
                line_txt = lines[ln - 1] if ln <= len(lines) else ""
                add_finding(
                    rule_id="CFG_DEBUG_ENABLED",
                    severity="high",
                    title="Application debug mode hardcoded or enabled",
                    description=(
                        "Running with DEBUG/reload enabled exposes stack traces, interactive "
                        "debuggers, or internal configuration details."
                    ),
                    file_path=rel_path,
                    line_number=ln,
                    line=line_txt,
                    remediation=(
                        "Default debug mode to False/off and enable it strictly in local "
                        "development via environment configuration."
                    ),
                )

            # FastAPI / Starlette CORSMiddleware or add_middleware(CORSMiddleware, ...)
            if "allow_origins" in kw_map and _ast_contains_wildcard(kw_map["allow_origins"]):
                allow_creds = (
                    _ast_const_bool(kw_map.get("allow_credentials", ast.Constant(False))) is True
                )
                origin_node = kw_map["allow_origins"]
                ln = getattr(origin_node, "lineno", node.lineno)
                line_txt = lines[ln - 1] if ln <= len(lines) else ""
                if allow_creds:
                    add_finding(
                        rule_id="CFG_CORS_WILDCARD_CREDENTIALS",
                        severity="critical",
                        title="Wildcard CORS origin combined with credentials",
                        description=(
                            "Allowing wildcard or reflected CORS origins alongside credentials "
                            "lets arbitrary third-party origins read authenticated responses."
                        ),
                        file_path=rel_path,
                        line_number=ln,
                        line=line_txt,
                        remediation=(
                            "Replace wildcard/reflected CORS origins with an explicit allowlist "
                            "of trusted frontend origins before enabling credentials."
                        ),
                    )
                else:
                    add_finding(
                        rule_id="CFG_CORS_WILDCARD",
                        severity="high",
                        title="Permissive wildcard CORS configuration",
                        description="CORS is configured with a wildcard or unrestricted origin.",
                        file_path=rel_path,
                        line_number=ln,
                        line=line_txt,
                        remediation=(
                            "Restrict CORS origins to an explicit allowlist of domains for each "
                            "deployment environment."
                        ),
                    )

            # TLS verify=False on HTTP client calls (requests/httpx/urllib)
            if (
                "verify" in kw_map
                and _ast_const_bool(kw_map["verify"]) is False
                and func_name
                in {
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                    "head",
                    "request",
                    "Client",
                    "AsyncClient",
                    "Session",
                }
            ):
                verify_node = kw_map["verify"]
                ln = getattr(verify_node, "lineno", node.lineno)
                line_txt = lines[ln - 1] if ln <= len(lines) else ""
                add_finding(
                    rule_id="CFG_TLS_VERIFY_DISABLED",
                    severity="critical",
                    title="TLS certificate verification disabled",
                    description=(
                        "Disabling SSL/TLS certificate validation exposes outbound requests to "
                        "man-in-the-middle interception and credential theft."
                    ),
                    file_path=rel_path,
                    line_number=ln,
                    line=line_txt,
                    remediation=(
                        "Re-enable strict TLS certificate verification and configure custom CA "
                        "bundles if connecting to private internal services."
                    ),
                )

    for ln in cors_allow_all_lines:
        line_txt = lines[ln - 1] if ln <= len(lines) else ""
        if django_cors_creds:
            add_finding(
                rule_id="CFG_CORS_WILDCARD_CREDENTIALS",
                severity="critical",
                title="Wildcard CORS origin combined with credentials",
                description=(
                    "CORS_ALLOW_ALL_ORIGINS combined with CORS_ALLOW_CREDENTIALS exposes "
                    "authenticated API responses to any origin."
                ),
                file_path=rel_path,
                line_number=ln,
                line=line_txt,
                remediation="Set CORS_ALLOWED_ORIGINS to trusted domains.",
            )
        else:
            add_finding(
                rule_id="CFG_CORS_WILDCARD",
                severity="high",
                title="Permissive wildcard CORS configuration",
                description="CORS is configured with a wildcard or unrestricted origin policy.",
                file_path=rel_path,
                line_number=ln,
                line=line_txt,
                remediation="Restrict CORS origins to an explicit allowlist of domains.",
            )


def scan_config(files: list[ScannedFile]) -> list[FindingCreate]:
    """Audit configuration, CORS, TLS, debug flags, cookie hardening, and framework defaults."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()

    def _add(
        *,
        rule_id: str,
        severity: Severity,
        title: str,
        description: str,
        file_path: str,
        line_number: int | None,
        line: str,
        remediation: str,
    ) -> None:
        dedupe_key = (rule_id, file_path, line_number)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        findings.append(
            FindingCreate(
                rule_id=rule_id,
                category="config",
                severity=severity,
                title=title[:200],
                description=description,
                file_path=file_path,
                line_number=line_number,
                evidence_redacted=sanitize_evidence_line(line),
                remediation=remediation,
            )
        )

    for scanned_file in files:
        rel_path = scanned_file.rel_path
        if len(rel_path) > _MAX_FILE_PATH_LENGTH:
            continue

        should_scan, is_dotenv, is_python = _is_scannable_config_target(rel_path)
        if not should_scan:
            continue

        try:
            content = scanned_file.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lines = content.splitlines()
        is_test = _is_test_file(rel_path)
        is_next_config = PurePosixPath(rel_path).name.lower().startswith("next.config.")
        express_line_num: int | None = None
        express_line_text = ""

        if is_python:
            _audit_python_ast(content, rel_path, lines, is_test, _add)

        idx = 0
        while idx < len(lines):
            line = lines[idx]
            if _is_comment_line(line):
                idx += 1
                continue

            line_number = idx + 1

            # 1. JS/TS/Header CORS wildcard & credential escalation across full config blocks
            if not is_python:
                if _BARE_EXPRESS_CORS_RE.search(line):
                    _add(
                        rule_id="CFG_CORS_WILDCARD",
                        severity="medium",
                        title="Express cors() middleware enabled without origin allowlist",
                        description=(
                            "Calling cors() with no options defaults to "
                            "Access-Control-Allow-Origin: *."
                        ),
                        file_path=rel_path,
                        line_number=line_number,
                        line=line,
                        remediation=(
                            "Pass explicit options to cors({ origin: allowedOrigins }) instead of "
                            "using unrestricted defaults."
                        ),
                    )
                elif _CORS_JS_CALL_RE.search(line):
                    block, end_idx = _extract_balanced_call_block(lines, idx, "(", ")")
                    if _CORS_ORIGIN_WILDCARD_RE.search(block):
                        origin_line = next(
                            (
                                block_idx + idx + 1
                                for block_idx, b_line in enumerate(block.splitlines())
                                if "origin" in b_line
                            ),
                            line_number,
                        )
                        origin_txt = lines[origin_line - 1]
                        if _CORS_CREDENTIALS_RE.search(block):
                            _add(
                                rule_id="CFG_CORS_WILDCARD_CREDENTIALS",
                                severity="critical",
                                title="Wildcard CORS origin combined with credentials",
                                description=(
                                    "Allowing wildcard or reflected CORS origins alongside "
                                    "credentials lets arbitrary origins read authenticated data."
                                ),
                                file_path=rel_path,
                                line_number=origin_line,
                                line=origin_txt,
                                remediation=(
                                    "Replace wildcard/reflected CORS origins with an explicit "
                                    "allowlist before enabling credentials."
                                ),
                            )
                        else:
                            _add(
                                rule_id="CFG_CORS_WILDCARD",
                                severity="high",
                                title="Permissive wildcard CORS configuration",
                                description=(
                                    "CORS is configured with a wildcard or unrestricted origin."
                                ),
                                file_path=rel_path,
                                line_number=origin_line,
                                line=origin_txt,
                                remediation=(
                                    "Restrict CORS origins to an explicit allowlist of domains."
                                ),
                            )
                elif _CORS_HEADER_WILDCARD_RE.search(line) or (
                    _CORS_ORIGIN_WILDCARD_RE.search(line)
                ):
                    nearby = _window_text(lines, idx, radius=6)
                    if _CORS_CREDENTIALS_RE.search(nearby):
                        _add(
                            rule_id="CFG_CORS_WILDCARD_CREDENTIALS",
                            severity="critical",
                            title="Wildcard CORS origin combined with credentials",
                            description=(
                                "Allowing wildcard or reflected CORS origins alongside credentials "
                                "lets arbitrary third-party origins read authenticated responses."
                            ),
                            file_path=rel_path,
                            line_number=line_number,
                            line=line,
                            remediation=(
                                "Replace wildcard/reflected CORS origins with an explicit "
                                "allowlist before enabling credentials."
                            ),
                        )
                    else:
                        _add(
                            rule_id="CFG_CORS_WILDCARD",
                            severity="high",
                            title="Permissive wildcard CORS configuration",
                            description="CORS is configured with a wildcard origin policy.",
                            file_path=rel_path,
                            line_number=line_number,
                            line=line,
                            remediation=(
                                "Restrict CORS origins to an explicit allowlist of domains."
                            ),
                        )

            # 2. Disabled TLS certificate verification (global/Node/SSL unverified patterns)
            if _TLS_DISABLE_RE.search(line):
                _add(
                    rule_id="CFG_TLS_VERIFY_DISABLED",
                    severity="critical",
                    title="TLS certificate verification disabled",
                    description=(
                        "Disabling SSL/TLS certificate validation exposes outbound requests to "
                        "man-in-the-middle interception and credential theft."
                    ),
                    file_path=rel_path,
                    line_number=line_number,
                    line=line,
                    remediation=(
                        "Re-enable strict TLS certificate verification and configure custom CA "
                        "bundles if connecting to private internal services."
                    ),
                )

            # 3. Dotenv debug flags (Python debug flags handled cleanly by AST above)
            if not is_test and is_dotenv and _ENV_DEBUG_TRUE_RE.search(line):
                _add(
                    rule_id="CFG_DEBUG_ENABLED",
                    severity="high",
                    title="Application debug mode hardcoded or enabled",
                    description=(
                        "Running with DEBUG/reload enabled exposes stack traces, interactive "
                        "debuggers, or internal configuration details."
                    ),
                    file_path=rel_path,
                    line_number=line_number,
                    line=line,
                    remediation=(
                        "Default debug mode to False/off and enable it strictly in local "
                        "development via environment configuration."
                    ),
                )

            # 4. Insecure cookie flags
            if _COOKIE_HTTPONLY_FALSE_RE.search(line) or (
                _COOKIE_SECURE_FALSE_RE.search(line)
                and _COOKIE_CONTEXT_RE.search(_window_text(lines, idx, radius=6))
            ):
                _add(
                    rule_id="CFG_INSECURE_COOKIE",
                    severity="medium",
                    title="Insecure cookie flag disables httpOnly or secure protection",
                    description=(
                        "Setting httpOnly=false or secure=false on cookies weakens session "
                        "protection against XSS theft or plaintext network interception."
                    ),
                    file_path=rel_path,
                    line_number=line_number,
                    line=line,
                    remediation=(
                        "Set httpOnly: true for session/auth cookies and enforce secure: true in "
                        "production HTTPS deployments."
                    ),
                )

            # 5. Next.js build/image safety overrides
            if is_next_config:
                if _NEXT_BUILD_BYPASS_RE.search(line):
                    _add(
                        rule_id="CFG_NEXT_BUILD_CHECKS_BYPASSED",
                        severity="medium",
                        title="Next.js TypeScript or ESLint build checks disabled",
                        description=(
                            "ignoreBuildErrors or ignoreDuringBuilds suppresses compile-time type "
                            "and lint safeguards during production builds."
                        ),
                        file_path=rel_path,
                        line_number=line_number,
                        line=line,
                        remediation=(
                            "Remove ignoreBuildErrors and ignoreDuringBuilds from next.config and "
                            "resolve type/lint errors before deployment."
                        ),
                    )
                if _NEXT_DANGEROUS_SVG_RE.search(line) and not _NEXT_CSP_RE.search(
                    _window_text(lines, idx, radius=5)
                ):
                    _add(
                        rule_id="CFG_NEXT_DANGEROUS_SVG",
                        severity="medium",
                        title="Next.js dangerouslyAllowSVG enabled without contentSecurityPolicy",
                        description=(
                            "Allowing arbitrary SVGs through Next.js Image Optimization without a "
                            "restrictive Content-Security-Policy can expose stored XSS vectors."
                        ),
                        file_path=rel_path,
                        line_number=line_number,
                        line=line,
                        remediation=(
                            "Disable dangerouslyAllowSVG or configure a strict "
                            "contentSecurityPolicy and contentDispositionType='attachment'."
                        ),
                    )

            # Track Express app creation for helmet check
            if not is_test and not is_python and express_line_num is None:
                if _EXPRESS_APP_RE.search(line):
                    express_line_num = line_number
                    express_line_text = line

            idx += 1

        if express_line_num is not None and not _EXPRESS_HELMET_RE.search(content):
            _add(
                rule_id="CFG_EXPRESS_MISSING_HELMET",
                severity="medium",
                title="Express application instantiated without helmet security headers",
                description=(
                    "An Express application is created without configuring helmet() security "
                    "headers (CSP, X-Content-Type-Options, HSTS, frameguards)."
                ),
                file_path=rel_path,
                line_number=express_line_num,
                line=express_line_text,
                remediation=(
                    "Install and register helmet middleware (app.use(helmet())) near the top of "
                    "the Express middleware chain."
                ),
            )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
