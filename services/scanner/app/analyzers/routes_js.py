import re
from collections.abc import Callable
from pathlib import PurePosixPath

from app.redaction import sanitize_evidence_line
from app.schemas import Category, FindingCreate, Severity
from app.walker import ScannedFile

_MAX_FILE_PATH_LENGTH = 4096
_JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".mts", ".cjs", ".cts"}

_EXPRESS_USE_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.use\s*\(")
_EXPRESS_MUTATION_ROUTE_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.(post|put|patch|delete)\s*\(",
    re.IGNORECASE,
)
_NEXT_APP_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)app/(?:.*/)?api/(?:.*/)?route\.(?:[jt]sx?|mjs|mts|cjs|cts)$",
    re.IGNORECASE,
)
_NEXT_PAGES_API_FILE_RE = re.compile(
    r"(?:^|/)pages/api/.+\.(?:[jt]sx?|mjs|mts|cjs|cts)$",
    re.IGNORECASE,
)
_NEXT_APP_EXPORT_FN_RE = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\s*\("
)
_NEXT_APP_EXPORT_CONST_RE = re.compile(r"\bexport\s+const\s+(POST|PUT|PATCH|DELETE)\s*=")
_NEXT_PAGES_EXPORT_DEFAULT_RE = re.compile(
    r"\bexport\s+default\s+(?:async\s+)?function\b|\bexport\s+default\s+(?:async\s+)?\("
)

_PUBLIC_ROUTE_RE = re.compile(
    r"^/?(?:api/(?:v\d+/)?)?(?:auth|login|signin|sign-in|signup|sign-up|register|logout|signout|"
    r"callback|oauth|webhook|webhooks|stripe-webhook|health|ping|forgot-password|reset-password)"
    r"(?:/|$|\?)",
    re.IGNORECASE,
)
_PUBLIC_NEXT_FILE_RE = re.compile(
    r"(?:^|/)api/(?:v\d+/)?(?:auth|login|signin|sign-in|signup|sign-up|register|logout|signout|"
    r"callback|oauth|webhook|webhooks|stripe-webhook|health|ping)(?:/|$)",
    re.IGNORECASE,
)

_AUTH_GUARD_RE = re.compile(
    r"\b(?:"
    r"requireAuth|createRequireAuth|authenticate|isAuthenticated|isAuthorized|"
    r"verifyToken|verifyJwt|verifySession|verifySessionToken|checkAuth|ensureAuth|"
    r"authMiddleware|withAuth|jwtAuth|passport\.authenticate|expressjwt|clerkMiddleware|"
    r"requireUser|requireAdmin|protect|authGuard|getServerSession|getSession|currentUser|"
    r"getAuth|getToken|supabase\.auth\.getUser"
    r")\b"
)
_AUTH_INLINE_CHECK_RE = re.compile(
    r"\b(?:req|request)\.(?:user|auth|session)\b|"
    r"\bheaders\s*(?:\.\s*get\s*\(\s*[\"']authorization[\"']|\[\s*[\"']authorization[\"'])|"
    r"\bauthorization\b|\bx-api-key\b|\bcookies\s*\(\s*\)",
    re.IGNORECASE,
)

_BODY_ACCESS_RE = re.compile(r"\breq\.body\b|\bawait\s+(?:req|request)\.json\s*\(\s*\)")
_UNVALIDATED_JSON_ASSIGN_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*await\s+(?:req|request)\.json\s*\(\s*\)"
)
_VALIDATION_RE = re.compile(
    r"\b(?:safeParse|parseAsync|safeParseAsync|validate|validateSync|validationResult|"
    r"matchedData|z\.object|yup|joi|valibot|ajv|superstruct|plainToInstance|parseBody)\b|"
    r"[A-Za-z_$][A-Za-z0-9_$]*Schema\.parse\s*\("
)
_ORM_WRITE_CALL_RE = re.compile(
    r"\.(?:create|createMany|update|updateMany|upsert|insert|insertMany|"
    r"findOneAndUpdate|findByIdAndUpdate|save)\s*\("
)


def _is_test_file(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    lower_parts = {part.lower() for part in posix.parts[:-1]}
    if lower_parts & {"tests", "test", "__tests__", "spec"}:
        return True
    name_lower = posix.name.lower()
    return ".test." in name_lower or ".spec." in name_lower


def _strip_js_comments(content: str) -> str:
    """Replace JS/TS line and block comments with spaces while keeping newlines and strings."""
    out: list[str] = []
    idx = 0
    length = len(content)
    in_quote: str | None = None
    escaped = False

    while idx < length:
        ch = content[idx]
        nxt = content[idx + 1] if idx + 1 < length else ""

        if in_quote is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            idx += 1
            continue

        if ch in {'"', "'", "`"}:
            in_quote = ch
            out.append(ch)
            idx += 1
            continue

        if ch == "/" and nxt == "/":
            out.extend("  ")
            idx += 2
            while idx < length and content[idx] != "\n":
                out.append(" ")
                idx += 1
            continue

        if ch == "/" and nxt == "*":
            out.extend("  ")
            idx += 2
            while idx < length:
                c = content[idx]
                c_nxt = content[idx + 1] if idx + 1 < length else ""
                if c == "*" and c_nxt == "/":
                    out.extend("  ")
                    idx += 2
                    break
                out.append("\n" if c == "\n" else " ")
                idx += 1
            continue

        out.append(ch)
        idx += 1

    return "".join(out)


def _extract_balanced_span(text: str, open_idx: int, open_ch: str, close_ch: str) -> str:
    """Extract a balanced delimiter slice from open_idx, respecting strings."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return ""

    depth = 0
    in_quote: str | None = None
    escaped = False
    limit = min(len(text), open_idx + 20_000)

    for idx in range(open_idx, limit):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue

        if ch in {'"', "'", "`"}:
            in_quote = ch
            continue

        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth <= 0:
                return text[open_idx : idx + 1]

    return text[open_idx:limit]


def _extract_route_string_arg(call_span: str) -> str | None:
    match = re.match(r"^\(\s*([\"'`])([^\"'`\r\n]*)\1", call_span)
    if match:
        return match.group(2)
    return None


def _has_mass_assignment(block_text: str) -> bool:
    if not _BODY_ACCESS_RE.search(block_text):
        return False

    body_vars = {"req.body", "request.body"}
    for match in _UNVALIDATED_JSON_ASSIGN_RE.finditer(block_text):
        body_vars.add(match.group(1))

    for write_match in _ORM_WRITE_CALL_RE.finditer(block_text):
        call_args = _extract_balanced_span(block_text, write_match.end() - 1, "(", ")")
        if "await" in call_args and ".json()" in call_args:
            return True
        for var in body_vars:
            if re.search(rf"(?:data\s*:\s*|\.\.\.\s*|\(\s*){re.escape(var)}\b", call_args):
                return True
    return False


def _line_for_offset(line_starts: list[int], offset: int) -> int:
    lo, hi = 0, len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi + 1


def _compute_line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _audit_body_validation(
    *,
    handler_body: str,
    rel_path: str,
    line_number: int,
    line_text: str,
    framework_label: str,
    add_finding: Callable[..., None],
) -> None:
    if not _BODY_ACCESS_RE.search(handler_body) or _VALIDATION_RE.search(handler_body):
        return

    if _has_mass_assignment(handler_body):
        add_finding(
            rule_id="DB_ORM_MASS_ASSIGNMENT",
            category="database",
            severity="high",
            title=f"Unvalidated {framework_label} request body passed directly to database write",
            description=(
                f"{framework_label} handler in {rel_path} passes raw request payload into an "
                "ORM create/update call without schema validation or field allowlisting."
            ),
            file_path=rel_path,
            line_number=line_number,
            line_text=line_text,
            remediation=(
                "Validate request payloads with Zod/Joi/Yup/Valibot and pass only explicitly "
                "allowlisted fields to ORM operations."
            ),
        )
    else:
        add_finding(
            rule_id="ROUTE_UNVALIDATED_BODY",
            category="auth",
            severity="medium",
            title=f"{framework_label} route reads request body without schema validation",
            description=(
                f"{framework_label} handler in {rel_path} reads req.body or request.json() "
                "without a runtime schema validator such as Zod, Yup, Joi, or Valibot."
            ),
            file_path=rel_path,
            line_number=line_number,
            line_text=line_text,
            remediation=(
                "Parse and validate incoming payloads with a strict schema (e.g. "
                "schema.safeParse(body)) before acting on user input."
            ),
        )


def scan_js_routes(files: list[ScannedFile]) -> list[FindingCreate]:
    """Audit Express and Next.js API routes for missing auth and unvalidated request bodies."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()

    def _add(
        *,
        rule_id: str,
        category: Category,
        severity: Severity,
        title: str,
        description: str,
        file_path: str,
        line_number: int | None,
        line_text: str,
        remediation: str,
    ) -> None:
        dedupe_key = (rule_id, file_path, line_number)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        findings.append(
            FindingCreate(
                rule_id=rule_id,
                category=category,
                severity=severity,
                title=title[:200],
                description=description,
                file_path=file_path,
                line_number=line_number,
                evidence_redacted=sanitize_evidence_line(line_text),
                remediation=remediation,
            )
        )

    for scanned_file in files:
        rel_path = scanned_file.rel_path
        if len(rel_path) > _MAX_FILE_PATH_LENGTH or _is_test_file(rel_path):
            continue

        suffix = PurePosixPath(rel_path).suffix.lower()
        if suffix not in _JS_EXTENSIONS:
            continue

        try:
            raw_content = scanned_file.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        code_text = _strip_js_comments(raw_content)
        raw_lines = raw_content.splitlines()
        line_starts = _compute_line_starts(code_text)

        # 1. Express / Fastify router-level auth middleware registration tracking
        router_auth_lines: dict[str, int] = {}
        for use_match in _EXPRESS_USE_RE.finditer(code_text):
            ident = use_match.group(1)
            use_call = _extract_balanced_span(code_text, use_match.end() - 1, "(", ")")
            if _AUTH_GUARD_RE.search(use_call):
                use_ln = _line_for_offset(line_starts, use_match.start())
                if ident not in router_auth_lines or use_ln < router_auth_lines[ident]:
                    router_auth_lines[ident] = use_ln

        # 2. Express / Fastify mutating routes
        for route_match in _EXPRESS_MUTATION_ROUTE_RE.finditer(code_text):
            ident = route_match.group(1)
            method = route_match.group(2).upper()
            route_ln = _line_for_offset(line_starts, route_match.start())
            route_call = _extract_balanced_span(code_text, route_match.end() - 1, "(", ")")
            route_path = _extract_route_string_arg(route_call) or ""
            is_public_route = bool(_PUBLIC_ROUTE_RE.search(route_path))

            line_txt = raw_lines[route_ln - 1] if route_ln <= len(raw_lines) else ""
            has_router_auth = ident in router_auth_lines and router_auth_lines[ident] < route_ln
            has_route_auth = bool(
                _AUTH_GUARD_RE.search(route_call) or _AUTH_INLINE_CHECK_RE.search(route_call)
            )

            if not is_public_route and not (has_router_auth or has_route_auth):
                _add(
                    rule_id="ROUTE_EXPRESS_MISSING_AUTH",
                    category="auth",
                    severity="high",
                    title=f"Unauthenticated Express {method} route '{route_path or ident}'",
                    description=(
                        f"{method} handler on {route_path or rel_path} has no route-level or "
                        "preceding router.use() authentication middleware."
                    ),
                    file_path=rel_path,
                    line_number=route_ln,
                    line_text=line_txt,
                    remediation=(
                        "Attach authentication middleware (e.g. requireAuth) before registering "
                        "state-changing routes."
                    ),
                )

            _audit_body_validation(
                handler_body=route_call,
                rel_path=rel_path,
                line_number=route_ln,
                line_text=line_txt,
                framework_label="Express",
                add_finding=_add,
            )

        # 3. Next.js App Router API routes
        if _NEXT_APP_ROUTE_FILE_RE.search(rel_path):
            is_public_file = bool(_PUBLIC_NEXT_FILE_RE.search(rel_path))
            handlers: list[tuple[str, int, str]] = []

            for fn_match in _NEXT_APP_EXPORT_FN_RE.finditer(code_text):
                method = fn_match.group(1)
                ln = _line_for_offset(line_starts, fn_match.start())
                brace_idx = code_text.find("{", fn_match.end() - 1)
                body = _extract_balanced_span(code_text, brace_idx, "{", "}")
                handlers.append((method, ln, body))

            for const_match in _NEXT_APP_EXPORT_CONST_RE.finditer(code_text):
                method = const_match.group(1)
                ln = _line_for_offset(line_starts, const_match.start())
                brace_idx = code_text.find("{", const_match.end())
                paren_idx = code_text.find("(", const_match.end())
                if brace_idx != -1 and (paren_idx == -1 or brace_idx < paren_idx):
                    inner = _extract_balanced_span(code_text, brace_idx, "{", "}")
                    body = code_text[const_match.end() : brace_idx] + inner
                elif paren_idx != -1:
                    inner = _extract_balanced_span(code_text, paren_idx, "(", ")")
                    body = code_text[const_match.end() : paren_idx] + inner
                else:
                    body = ""
                handlers.append((method, ln, body))

            for method, ln, body in handlers:
                line_txt = raw_lines[ln - 1] if ln <= len(raw_lines) else ""
                has_auth = bool(_AUTH_GUARD_RE.search(body) or _AUTH_INLINE_CHECK_RE.search(body))
                if not is_public_file and not has_auth:
                    _add(
                        rule_id="ROUTE_NEXTJS_MISSING_AUTH",
                        category="auth",
                        severity="high",
                        title=f"Unauthenticated Next.js API {method} handler",
                        description=(
                            f"Exported Next.js {method} handler in {rel_path} lacks session or "
                            "token verification."
                        ),
                        file_path=rel_path,
                        line_number=ln,
                        line_text=line_txt,
                        remediation=(
                            "Verify the caller session or bearer token at the start of the route "
                            "handler and return 401 when unauthenticated."
                        ),
                    )

                _audit_body_validation(
                    handler_body=body,
                    rel_path=rel_path,
                    line_number=ln,
                    line_text=line_txt,
                    framework_label="Next.js App Router",
                    add_finding=_add,
                )

        # 4. Next.js Pages API routes
        elif _NEXT_PAGES_API_FILE_RE.search(rel_path) and not _PUBLIC_NEXT_FILE_RE.search(rel_path):
            default_match = _NEXT_PAGES_EXPORT_DEFAULT_RE.search(code_text)
            if default_match:
                ln = _line_for_offset(line_starts, default_match.start())
                brace_idx = code_text.find("{", default_match.end() - 1)
                body = _extract_balanced_span(code_text, brace_idx, "{", "}")
                line_txt = raw_lines[ln - 1] if ln <= len(raw_lines) else ""
                has_auth = bool(_AUTH_GUARD_RE.search(body) or _AUTH_INLINE_CHECK_RE.search(body))
                if not has_auth:
                    _add(
                        rule_id="ROUTE_NEXTJS_MISSING_AUTH",
                        category="auth",
                        severity="high",
                        title="Unauthenticated Next.js Pages API handler",
                        description=(
                            f"Default API handler in {rel_path} lacks session or token checks."
                        ),
                        file_path=rel_path,
                        line_number=ln,
                        line_text=line_txt,
                        remediation=(
                            "Enforce server-side session or token verification before serving or "
                            "mutating data."
                        ),
                    )
                _audit_body_validation(
                    handler_body=body,
                    rel_path=rel_path,
                    line_number=ln,
                    line_text=line_txt,
                    framework_label="Next.js Pages API",
                    add_finding=_add,
                )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
