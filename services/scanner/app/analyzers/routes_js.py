import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from app.redaction import sanitize_evidence_line
from app.schemas import Category, FindingCreate, Severity
from app.walker import ScannedFile

_MAX_FILE_PATH_LENGTH = 4096
_JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".mts", ".cjs", ".cts"}

_EXPRESS_INIT_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?:(?:express\s*\.\s*)?Router|express|fastify|Fastify)\s*\(",
)
_NON_ROUTER_INIT_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?:new\s+(?:Map|Set|WeakMap|WeakSet|URL|Headers)\b|axios\b|got\b|ky\b|superagent\b)",
)
_FRAMEWORK_IMPORT_RE = re.compile(
    r"""\bfrom\s+["'](?:express|fastify)["']|\brequire\s*\(\s*["'](?:express|fastify)["']\s*\)"""
)
_DEFAULT_ROUTER_IDENT_RE = re.compile(r"^(?:app|router|fastify|[A-Za-z_$][A-Za-z0-9_$]*Router)$")

_EXPRESS_USE_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.use\s*\(")
_EXPRESS_MUTATION_ROUTE_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.(post|put|patch|delete)\s*\(",
    re.IGNORECASE,
)

# Match any Next.js App Router route file (inside or outside /api/)
_NEXT_APP_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)app/(?:.+/)?route\.(?:[jt]sx?|mjs|mts|cjs|cts)$",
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
_NEXT_PAGES_EXPORT_DEFAULT_INLINE_RE = re.compile(
    r"\bexport\s+default\s+(?:async\s+)?function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\("
)
_NEXT_PAGES_EXPORT_DEFAULT_ARROW_RE = re.compile(r"\bexport\s+default\s+(?:async\s*)?\(")
_NEXT_PAGES_EXPORT_DEFAULT_IDENT_RE = re.compile(
    r"\bexport\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;?"
)
_NEXT_PAGES_EXPORT_DEFAULT_WRAPPED_RE = re.compile(
    r"\bexport\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)

_PUBLIC_SEGMENT_PAT = (
    r"(?:auth|login|signin|sign-in|signup|sign-up|register|logout|signout|"
    r"callback|oauth|webhook|webhooks|stripe-webhook|health|ping|forgot-password|reset-password)"
)
_PUBLIC_ROUTE_RE = re.compile(
    rf"^/?(?:api/(?:v\d+/)?)?{_PUBLIC_SEGMENT_PAT}(?:/|$|\?)",
    re.IGNORECASE,
)
# Exclude look-alike segment names (healthcheck-admin.ts) while matching api/auth/* & api/login.ts
_PUBLIC_NEXT_STRICT_RE = re.compile(
    rf"(?:^|/)(?:app|pages)/(?:api/(?:v\d+/)?)?(?:.*/)?{_PUBLIC_SEGMENT_PAT}"
    r"(?:/|\.(?:[jt]sx?|mjs|mts|cjs|cts)$)"
    rf"|(?:^|/)api/(?:v\d+/)?{_PUBLIC_SEGMENT_PAT}(?:/|$|\.(?:[jt]sx?|mjs|mts|cjs|cts)$)",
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

_BODY_ACCESS_RE = re.compile(r"\b(?:req|request)\.body\b|\bawait\s+(?:req|request)\.json\s*\(\s*\)")
_UNVALIDATED_JSON_ASSIGN_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*await\s+(?:req|request)\.json\s*\(\s*\)"
)
_VALIDATOR_BINDING_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?:z\.|zod\.|yup\.|Joi\.|joi\.|v\.|valibot\.|ajv\.compile\b|superstruct\b)"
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


@dataclass(frozen=True, slots=True)
class _MiddlewareMount:
    offset: int
    prefix: str | None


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


def _find_matching_delimiter(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching close_ch for open_ch at open_idx, or -1 if unmatched."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return -1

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
                return idx

    return -1


def _extract_balanced_span(text: str, open_idx: int, open_ch: str, close_ch: str) -> str:
    """Extract a balanced delimiter slice from open_idx, respecting strings."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return ""
    close_idx = _find_matching_delimiter(text, open_idx, open_ch, close_ch)
    if close_idx != -1:
        return text[open_idx : close_idx + 1]
    return text[open_idx : min(len(text), open_idx + 20_000)]


def _extract_route_string_arg(call_span: str) -> str | None:
    match = re.match(r"^\(\s*([\"'`])([^\"'`\r\n]*)\1", call_span)
    if match:
        return match.group(2)
    return None


def _mount_prefix_covers_route(mount_prefix: str | None, route_path: str) -> bool:
    if mount_prefix is None or mount_prefix in {"", "/"}:
        return True
    normalized_mount = mount_prefix.rstrip("/")
    normalized_route = route_path.rstrip("/") or "/"
    return normalized_route == normalized_mount or normalized_route.startswith(
        f"{normalized_mount}/"
    )


def _find_function_body_open_brace(text: str, params_open_idx: int) -> int:
    """Locate the opening `{` of a JS/TS function body after its parameter list and return type."""
    params_close_idx = _find_matching_delimiter(text, params_open_idx, "(", ")")
    if params_close_idx == -1:
        return -1

    idx = params_close_idx + 1
    length = len(text)
    while idx < length and text[idx].isspace():
        idx += 1

    # Skip optional TS return type `: TypeExpr` before the function body `{`
    if idx < length and text[idx] == ":":
        idx += 1
        angle_depth = 0
        paren_depth = 0
        bracket_depth = 0
        in_quote: str | None = None
        escaped = False
        while idx < length:
            ch = text[idx]
            if in_quote is not None:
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
            elif ch == "<":
                angle_depth += 1
            elif ch == ">" and angle_depth > 0:
                angle_depth -= 1
            elif ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == "{" and angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                # An inline object return type `{ ... }` is itself followed by another `{` body.
                brace_end = _find_matching_delimiter(text, idx, "{", "}")
                if brace_end != -1:
                    after = brace_end + 1
                    while after < length and text[after].isspace():
                        after += 1
                    if after < length and text[after] in {"{", "|", "&"}:
                        idx = brace_end + 1
                        continue
                return idx
            idx += 1
        return -1

    if idx < length and text[idx] == "{":
        return idx
    return -1


def _extract_rhs_callable_span(text: str, start_idx: int) -> str:
    """Extract a Next.js exported const RHS (wrapper call, arrow function, or concise arrow)."""
    idx = start_idx
    length = len(text)
    while idx < length and text[idx].isspace():
        idx += 1
    if idx >= length:
        return ""

    # Wrapped export: e.g. `withAuth(async (req) => { ... })` (skip `async (...)` arrows)
    if re.match(r"(?!async\b)[A-Za-z_$][A-Za-z0-9_$]*\s*\(", text[idx:]):
        paren_idx = text.find("(", idx)
        return text[idx:paren_idx] + _extract_balanced_span(text, paren_idx, "(", ")")

    # Direct arrow function: `[async] (params) [: ReturnType] => { ... }` or concise expr
    arrow_pos = -1
    scan = idx
    paren_depth = 0
    angle_depth = 0
    in_quote: str | None = None
    escaped = False
    limit = min(length, idx + 4_000)

    while scan < limit - 1:
        ch = text[scan]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            scan += 1
            continue
        if ch in {'"', "'", "`"}:
            in_quote = ch
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth > 0 and text[scan - 1 : scan + 1] != "=>":
            angle_depth -= 1
        elif text[scan : scan + 2] == "=>" and paren_depth == 0 and angle_depth == 0:
            arrow_pos = scan
            break
        elif ch in {";", "\n"} and paren_depth == 0 and scan > idx and "=>" not in text[idx:scan]:
            break
        scan += 1

    if arrow_pos == -1:
        return ""

    after_arrow = arrow_pos + 2
    while after_arrow < length and text[after_arrow].isspace():
        after_arrow += 1
    if after_arrow < length and text[after_arrow] == "{":
        body_span = _extract_balanced_span(text, after_arrow, "{", "}")
        return text[idx:after_arrow] + body_span

    # Concise arrow body up to statement terminator `;`
    semi_idx = text.find(";", after_arrow)
    end_idx = semi_idx + 1 if semi_idx != -1 else min(length, after_arrow + 1_000)
    return text[idx:end_idx]


def _resolve_pages_default_declaration(code_text: str, ident: str) -> tuple[int, str] | None:
    """Resolve `export default ident` to its local function or variable handler declaration."""
    fn_re = re.compile(rf"\b(?:export\s+)?(?:async\s+)?function\s+{re.escape(ident)}\s*\(")
    fn_match = fn_re.search(code_text)
    if fn_match:
        body_brace = _find_function_body_open_brace(code_text, fn_match.end() - 1)
        if body_brace != -1:
            return fn_match.start(), _extract_balanced_span(code_text, body_brace, "{", "}")

    var_re = re.compile(rf"\b(?:const|let|var)\s+{re.escape(ident)}\s*=")
    var_match = var_re.search(code_text)
    if var_match:
        rhs = _extract_rhs_callable_span(code_text, var_match.end())
        if rhs:
            return var_match.start(), rhs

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


def _has_schema_validation(block_text: str, validator_names: set[str]) -> bool:
    if _VALIDATION_RE.search(block_text):
        return True
    if validator_names:
        names_alt = "|".join(re.escape(name) for name in sorted(validator_names))
        if re.search(
            rf"\b(?:{names_alt})\.(?:parse|safeParse|parseAsync|safeParseAsync|validate)\s*\(",
            block_text,
        ):
            return True
    return bool(
        re.search(
            r"(?<!JSON)(?<!Date)(?<!URL)(?<!qs)(?<!querystring)(?<!path)\."
            r"parse\s*\(\s*(?:req\.body|request\.body|body|payload|input|data)\b",
            block_text,
        )
    )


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
    validator_names: set[str],
    rel_path: str,
    line_number: int,
    line_text: str,
    framework_label: str,
    add_finding: Callable[..., None],
) -> None:
    if not _BODY_ACCESS_RE.search(handler_body) or _has_schema_validation(
        handler_body, validator_names
    ):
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
                f"{framework_label} handler in {rel_path} reads req.body, request.body, or "
                "request.json() without a runtime schema validator such as Zod, Yup, Joi, or "
                "Valibot."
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
    """Audit Express/Fastify and Next.js API routes for missing auth and unvalidated payloads."""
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

        validator_names = {m.group(1) for m in _VALIDATOR_BINDING_RE.finditer(code_text)}
        declared_routers = {m.group(1) for m in _EXPRESS_INIT_RE.finditer(code_text)}
        non_routers = {m.group(1) for m in _NON_ROUTER_INIT_RE.finditer(code_text)}
        has_framework_import = bool(_FRAMEWORK_IMPORT_RE.search(code_text))

        # 1. Express / Fastify router-level auth middleware registration tracking
        router_auth_mounts: dict[str, list[_MiddlewareMount]] = {}
        for use_match in _EXPRESS_USE_RE.finditer(code_text):
            ident = use_match.group(1)
            use_call = _extract_balanced_span(code_text, use_match.end() - 1, "(", ")")
            if _AUTH_GUARD_RE.search(use_call):
                mount_prefix = _extract_route_string_arg(use_call)
                router_auth_mounts.setdefault(ident, []).append(
                    _MiddlewareMount(offset=use_match.start(), prefix=mount_prefix)
                )

        # 2. Express / Fastify mutating routes
        for route_match in _EXPRESS_MUTATION_ROUTE_RE.finditer(code_text):
            ident = route_match.group(1)
            if ident in non_routers:
                continue

            is_known_router = ident in declared_routers or (
                _DEFAULT_ROUTER_IDENT_RE.match(ident) is not None
                and (has_framework_import or ident in router_auth_mounts)
            )
            route_call = _extract_balanced_span(code_text, route_match.end() - 1, "(", ")")
            route_path = _extract_route_string_arg(route_call)
            if route_path is None:
                continue
            looks_like_route_handler = bool(
                re.search(
                    r"=>|\bfunction\b|\(\s*(?:req|request)\s*[,)]|\b(?:res|reply)\b",
                    route_call,
                )
            )
            if not is_known_router and not (
                has_framework_import and route_path.startswith("/") and looks_like_route_handler
            ):
                continue

            method = route_match.group(2).upper()
            route_offset = route_match.start()
            route_ln = _line_for_offset(line_starts, route_offset)
            is_public_route = bool(_PUBLIC_ROUTE_RE.search(route_path))

            line_txt = raw_lines[route_ln - 1] if route_ln <= len(raw_lines) else ""
            has_router_auth = any(
                mount.offset < route_offset and _mount_prefix_covers_route(mount.prefix, route_path)
                for mount in router_auth_mounts.get(ident, [])
            )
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
                validator_names=validator_names,
                rel_path=rel_path,
                line_number=route_ln,
                line_text=line_txt,
                framework_label="Express",
                add_finding=_add,
            )

        # 3. Next.js App Router route handlers (under app/**/route.*)
        if _NEXT_APP_ROUTE_FILE_RE.search(rel_path):
            is_public_file = bool(_PUBLIC_NEXT_STRICT_RE.search(rel_path))
            handlers: list[tuple[str, int, str]] = []

            for fn_match in _NEXT_APP_EXPORT_FN_RE.finditer(code_text):
                method = fn_match.group(1)
                ln = _line_for_offset(line_starts, fn_match.start())
                body_brace = _find_function_body_open_brace(code_text, fn_match.end() - 1)
                body = (
                    _extract_balanced_span(code_text, body_brace, "{", "}")
                    if body_brace != -1
                    else ""
                )
                handlers.append((method, ln, body))

            for const_match in _NEXT_APP_EXPORT_CONST_RE.finditer(code_text):
                method = const_match.group(1)
                ln = _line_for_offset(line_starts, const_match.start())
                body = _extract_rhs_callable_span(code_text, const_match.end())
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
                    validator_names=validator_names,
                    rel_path=rel_path,
                    line_number=ln,
                    line_text=line_txt,
                    framework_label="Next.js App Router",
                    add_finding=_add,
                )

        # 4. Next.js Pages API routes (keep body auditing active even on public endpoints)
        elif _NEXT_PAGES_API_FILE_RE.search(rel_path):
            is_public_file = bool(_PUBLIC_NEXT_STRICT_RE.search(rel_path))
            handler_offset: int | None = None
            body = ""

            inline_fn = _NEXT_PAGES_EXPORT_DEFAULT_INLINE_RE.search(code_text)
            inline_arrow = _NEXT_PAGES_EXPORT_DEFAULT_ARROW_RE.search(code_text)
            wrapped_call = _NEXT_PAGES_EXPORT_DEFAULT_WRAPPED_RE.search(code_text)
            ident_export = _NEXT_PAGES_EXPORT_DEFAULT_IDENT_RE.search(code_text)

            if inline_fn:
                handler_offset = inline_fn.start()
                body_brace = _find_function_body_open_brace(code_text, inline_fn.end() - 1)
                if body_brace != -1:
                    body = _extract_balanced_span(code_text, body_brace, "{", "}")
            elif inline_arrow:
                handler_offset = inline_arrow.start()
                body = _extract_rhs_callable_span(code_text, inline_arrow.end() - 1)
            elif wrapped_call:
                handler_offset = wrapped_call.start()
                body = wrapped_call.group(1) + _extract_balanced_span(
                    code_text, wrapped_call.end() - 1, "(", ")"
                )
            elif ident_export:
                resolved = _resolve_pages_default_declaration(code_text, ident_export.group(1))
                if resolved is not None:
                    handler_offset, body = resolved
                else:
                    handler_offset = ident_export.start()

            if handler_offset is not None:
                ln = _line_for_offset(line_starts, handler_offset)
                line_txt = raw_lines[ln - 1] if ln <= len(raw_lines) else ""
                has_auth = bool(_AUTH_GUARD_RE.search(body) or _AUTH_INLINE_CHECK_RE.search(body))
                if not is_public_file and not has_auth:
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
                    validator_names=validator_names,
                    rel_path=rel_path,
                    line_number=ln,
                    line_text=line_txt,
                    framework_label="Next.js Pages API",
                    add_finding=_add,
                )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
