import ast
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from app.redaction import is_placeholder_value, redact_secret, sanitize_evidence_line
from app.schemas import Category, FindingCreate, Severity
from app.walker import ScannedFile

_MAX_FILE_PATH_LENGTH = 4096

_SUBPROCESS_CALLS = {
    "run",
    "Popen",
    "call",
    "check_call",
    "check_output",
    "getoutput",
    "getstatusoutput",
}
_OS_SHELL_CALLS = {"system", "popen"}
_PICKLE_LOAD_CALLS = {"load", "loads"}
_PICKLE_MODULES = {"pickle", "_pickle", "cPickle", "dill", "marshal", "shelve"}
_SQL_EXECUTE_METHODS = {"execute", "executemany", "executescript", "raw"}
_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader"}
_FRAMEWORK_SECRET_KEYS = {"SECRET_KEY", "JWT_SECRET_KEY", "JWT_SECRET", "FLASK_SECRET_KEY"}
_APP_CONFIG_SECRET_KEYS = {"SECRET_KEY", "JWT_SECRET_KEY"}
_SQL_KEYWORD_RE = re.compile(r"(?:^|\b)(?:select|insert|update|delete|drop|alter|with)(?:\s|$)")


@dataclass(frozen=True, slots=True)
class _FindingDraft:
    rule_id: str
    category: Category
    severity: Severity
    title: str
    description: str
    line_number: int
    remediation: str


def _is_test_file(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    lower_parts = {part.lower() for part in posix.parts[:-1]}
    if lower_parts & {"tests", "test", "__tests__", "spec"}:
        return True
    name_lower = posix.name.lower()
    return name_lower.startswith("test_") or name_lower.endswith("_test.py")


def _iter_expr_nodes(root: ast.AST) -> list[ast.AST]:
    """Traverse an AST expression iteratively without risking Python call-stack overflow."""
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = [root]
    while stack:
        current = stack.pop()
        nodes.append(current)
        stack.extend(ast.iter_child_nodes(current))
    return nodes


def _resolve_qualified_call(func: ast.AST, aliases: dict[str, str]) -> str:
    """Resolve an AST call target into a normalized dotted symbol path."""
    parts: list[str] = []
    cur: ast.AST = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        head = aliases.get(cur.id, cur.id)
        parts.append(head)
        return ".".join(reversed(parts))
    return ""


def _const_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _contains_dynamic_part(node: ast.AST) -> bool:
    """Iteratively check whether an additive string expression includes non-constant parts."""
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            stack.append(current.left)
            stack.append(current.right)
        elif isinstance(current, ast.Constant) and isinstance(current.value, str):
            continue
        else:
            return True
    return False


def _has_dynamic_sql_expression(node: ast.AST, dynamic_vars: set[str]) -> bool:
    """Return True if node builds a SQL query dynamically via interpolation or concatenation."""
    if isinstance(node, ast.Name):
        return node.id in dynamic_vars

    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _const_str(node.left) is not None or isinstance(node.left, ast.JoinedStr)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _contains_dynamic_part(node)

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _const_str(node.func.value) is not None or isinstance(node.func.value, ast.Name)

    return False


def _looks_like_sql_string(node: ast.AST) -> bool:
    """Check whether node contains SQL statement keywords regardless of whitespace/newlines."""
    pieces: list[str] = []
    for sub in _iter_expr_nodes(node):
        s = _const_str(sub)
        if s:
            pieces.append(s.lower())
    collapsed = " ".join(" ".join(pieces).split())
    return bool(_SQL_KEYWORD_RE.search(collapsed))


def _is_safe_yaml_loader_node(node: ast.AST, aliases: dict[str, str]) -> bool:
    resolved = _resolve_qualified_call(node, aliases)
    leaf = resolved.split(".")[-1] if resolved else ""
    return leaf in _SAFE_YAML_LOADERS


def _jwt_call_has_weak_verification(node: ast.Call) -> str | None:
    """Inspect jwt.decode(...) arguments for disabled signature verification or 'none' alg."""
    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

    if "verify" in kw_map and _const_bool(kw_map["verify"]) is False:
        return "jwt.decode(..., verify=False) disables signature verification"

    if "options" in kw_map:
        opts = kw_map["options"]
        if isinstance(opts, ast.Dict):
            for key_node, val_node in zip(opts.keys, opts.values, strict=False):
                if key_node is not None and _const_str(key_node) == "verify_signature":
                    if _const_bool(val_node) is False:
                        return "JWT verification disabled via options={'verify_signature': False}"
        elif isinstance(opts, ast.Call):
            for opt_kw in opts.keywords:
                if opt_kw.arg == "verify_signature" and _const_bool(opt_kw.value) is False:
                    return "JWT verification disabled via options=dict(verify_signature=False)"

    for alg_kw in ("algorithm", "algorithms"):
        if alg_kw in kw_map:
            alg_node = kw_map[alg_kw]
            alg_val = _const_str(alg_node)
            if alg_val and alg_val.lower() == "none":
                return "JWT decode allows unsecured 'none' algorithm"
            if isinstance(alg_node, (ast.List, ast.Tuple, ast.Set)):
                for elt in alg_node.elts:
                    elt_val = _const_str(elt)
                    if elt_val and elt_val.lower() == "none":
                        return "JWT decode algorithms list allows unsecured 'none' algorithm"
    return None


def _fold_constant_str(node: ast.AST) -> str | None:
    """Iteratively evaluate a string literal or concatenated constant string expression."""
    parts: list[str] = []
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            parts.append(current.value)
        elif isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            # Push right first so left is popped first
            stack.append(current.right)
            stack.append(current.left)
        else:
            return None
    return "".join(parts) if parts else None


def _extract_source_secret_tokens(
    value_node: ast.AST,
    decoded_secret: str,
    lines: list[str],
) -> tuple[str, list[str]]:
    """Extract both decoded secret and exact raw source tokens for complete line redaction."""
    tokens: list[str] = [decoded_secret]
    ln = value_node.lineno
    end_ln = getattr(value_node, "end_lineno", ln) or ln
    col = value_node.col_offset
    end_col = getattr(value_node, "end_col_offset", None)

    if 1 <= ln <= len(lines):
        if end_ln == ln and end_col is not None:
            raw_segments = [lines[ln - 1][col:end_col]]
        else:
            raw_segments = [lines[ln - 1][col:]]
            for mid_ln in range(ln + 1, min(end_ln, len(lines)) + 1):
                raw_segments.append(lines[mid_ln - 1])

        for raw_segment in raw_segments:
            if not raw_segment:
                continue
            tokens.append(raw_segment)
            for match in re.finditer(r'("""|\'\'\'|"|\')(.*?)(?<!\\)\1', raw_segment):
                inner = match.group(2)
                if inner:
                    tokens.append(inner)
            if (
                len(raw_segment) >= 2
                and raw_segment[0] == raw_segment[-1]
                and raw_segment[0] in {'"', "'"}
            ):
                inner_whole = raw_segment[1:-1]
                if inner_whole:
                    tokens.append(inner_whole)

    return redact_secret(decoded_secret), [tok for tok in tokens if tok]


def _extract_framework_secret_assignment(
    stmt: ast.stmt,
    lines: list[str],
) -> tuple[str, str, list[str]] | None:
    """Return (key_name, decoded_secret, redaction_tokens) if stmt hardcodes a framework key."""
    if isinstance(stmt, ast.Assign):
        secret_str = _fold_constant_str(stmt.value)
        if secret_str is None or is_placeholder_value(secret_str):
            return None
        for target in stmt.targets:
            matched_key: str | None = None
            if isinstance(target, ast.Name) and target.id in _FRAMEWORK_SECRET_KEYS:
                matched_key = target.id
            elif isinstance(target, ast.Attribute) and target.attr == "secret_key":
                matched_key = "secret_key"
            elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                key_s = _const_str(target.slice)
                if key_s in _APP_CONFIG_SECRET_KEYS:
                    matched_key = key_s
            if matched_key:
                _, tokens = _extract_source_secret_tokens(stmt.value, secret_str, lines)
                return matched_key, secret_str, tokens
        return None

    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        secret_str = _fold_constant_str(stmt.value)
        if (
            isinstance(stmt.target, ast.Name)
            and stmt.target.id in _FRAMEWORK_SECRET_KEYS
            and secret_str is not None
            and not is_placeholder_value(secret_str)
        ):
            _, tokens = _extract_source_secret_tokens(stmt.value, secret_str, lines)
            return stmt.target.id, secret_str, tokens

    return None


def _inspect_calls_in_expr(
    *,
    expr_root: ast.AST,
    aliases: dict[str, str],
    dynamic_sql_vars: set[str],
    rel_path: str,
    add_draft: Callable[[_FindingDraft], None],
) -> None:
    """Inspect all Call nodes inside a single expression without entering nested functions."""
    stack: list[ast.AST] = [expr_root]
    while stack:
        node = stack.pop()
        # Do not descend into child statements if an expression somehow contains one
        stack.extend(ast.iter_child_nodes(node))

        if not isinstance(node, ast.Call):
            continue

        ln = node.lineno
        qualified = _resolve_qualified_call(node.func, aliases)
        leaf_name = qualified.split(".")[-1] if qualified else ""

        # eval(...) / exec(...)
        if qualified in {"eval", "exec"}:
            add_draft(
                _FindingDraft(
                    rule_id="PY_DYNAMIC_EVAL_EXEC",
                    category="architecture",
                    severity="critical",
                    title=f"Dynamic Python code execution via {qualified}()",
                    description=(
                        f"Calling {qualified}() executes arbitrary strings as Python code, risking "
                        "remote code execution if untrusted data reaches it."
                    ),
                    line_number=ln,
                    remediation=(
                        "Replace eval/exec with ast.literal_eval for structured literals or "
                        "explicit dispatch tables."
                    ),
                )
            )
            continue

        # os.system / os.popen / subprocess(..., shell=True)
        if qualified in {f"os.{name}" for name in _OS_SHELL_CALLS}:
            add_draft(
                _FindingDraft(
                    rule_id="PY_COMMAND_INJECTION",
                    category="architecture",
                    severity="critical",
                    title=f"OS shell invocation via {qualified}()",
                    description=(
                        f"{qualified}() executes a string in a subshell, enabling shell command "
                        "injection when inputs are interpolated."
                    ),
                    line_number=ln,
                    remediation="Use subprocess.run([...], shell=False) with an argument list.",
                )
            )
            continue

        if any(qualified == f"subprocess.{fn}" for fn in _SUBPROCESS_CALLS):
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            if leaf_name in {"getoutput", "getstatusoutput"} or (
                "shell" in kw_map and _const_bool(kw_map["shell"]) is True
            ):
                add_draft(
                    _FindingDraft(
                        rule_id="PY_COMMAND_INJECTION",
                        category="architecture",
                        severity="critical",
                        title=f"Subprocess command executed with shell=True ({qualified})",
                        description=(
                            f"{qualified}() executes commands via the system shell, exposing "
                            "command injection risks."
                        ),
                        line_number=ln,
                        remediation=("Pass commands as a list of arguments and set shell=False."),
                    )
                )
                continue

        # Unsafe deserialization
        mod_prefix = qualified.split(".")[0] if "." in qualified else ""
        if mod_prefix in _PICKLE_MODULES and leaf_name in _PICKLE_LOAD_CALLS:
            add_draft(
                _FindingDraft(
                    rule_id="PY_UNSAFE_DESERIALIZATION",
                    category="architecture",
                    severity="critical",
                    title=f"Unsafe binary deserialization via {qualified}()",
                    description=(
                        f"{qualified}() can deserialize arbitrary Python objects from "
                        "untrusted payloads."
                    ),
                    line_number=ln,
                    remediation="Use JSON or Pydantic validation instead of pickle/marshal.",
                )
            )
            continue

        if qualified in {"yaml.unsafe_load", "yaml.load"}:
            if qualified == "yaml.unsafe_load":
                is_safe_yaml = False
            else:
                kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                loader_node = kw_map.get("Loader") or (
                    node.args[1] if len(node.args) >= 2 else None
                )
                is_safe_yaml = loader_node is not None and _is_safe_yaml_loader_node(
                    loader_node, aliases
                )
            if not is_safe_yaml:
                add_draft(
                    _FindingDraft(
                        rule_id="PY_UNSAFE_DESERIALIZATION",
                        category="architecture",
                        severity="high",
                        title="Unsafe YAML deserialization without SafeLoader",
                        description=(
                            "yaml.load() without SafeLoader or CSafeLoader can construct arbitrary "
                            "Python objects from untrusted YAML documents."
                        ),
                        line_number=ln,
                        remediation="Replace yaml.load(...) with yaml.safe_load(...) cleanly.",
                    )
                )
                continue

        # Weak JWT signature verification
        if qualified == "jwt.decode" or (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "decode"
            and "jwt" in qualified.lower()
        ):
            jwt_reason = _jwt_call_has_weak_verification(node)
            if jwt_reason:
                add_draft(
                    _FindingDraft(
                        rule_id="PY_WEAK_JWT_VERIFICATION",
                        category="auth",
                        severity="critical",
                        title="Weak or disabled JWT signature verification",
                        description=f"{jwt_reason} in {rel_path}.",
                        line_number=ln,
                        remediation=(
                            "Require cryptographic signature verification and restrict algorithms "
                            "to expected values such as ['HS256'] or ['RS256']."
                        ),
                    )
                )
                continue

        # SQL injection in execute / executemany / raw / sqlalchemy.text
        is_db_exec = (
            isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_EXECUTE_METHODS
        ) or qualified in {"sqlalchemy.text", "sqlalchemy.sql.text"}
        if is_db_exec and node.args:
            sql_arg = node.args[0]
            if _has_dynamic_sql_expression(sql_arg, dynamic_sql_vars) and (
                isinstance(sql_arg, ast.Name) or _looks_like_sql_string(sql_arg)
            ):
                add_draft(
                    _FindingDraft(
                        rule_id="PY_SQL_INJECTION",
                        category="database",
                        severity="critical",
                        title="Dynamic string interpolation in SQL query execution",
                        description=(
                            "SQL statement uses f-strings, %-formatting, .format(), "
                            "or string concatenation instead of bind parameters."
                        ),
                        line_number=ln,
                        remediation=(
                            "Use parameterized queries (bind placeholders) instead of formatting "
                            "user values into SQL strings."
                        ),
                    )
                )


def _update_sql_binding(target_name: str, value_node: ast.AST, dynamic_sql_vars: set[str]) -> None:
    """Update dynamic SQL tracking for target_name in execution order, clearing safe rebinds."""
    if isinstance(value_node, ast.Name):
        if value_node.id in dynamic_sql_vars:
            dynamic_sql_vars.add(target_name)
        else:
            dynamic_sql_vars.discard(target_name)
        return

    if _looks_like_sql_string(value_node) and _has_dynamic_sql_expression(
        value_node, dynamic_sql_vars
    ):
        dynamic_sql_vars.add(target_name)
    else:
        dynamic_sql_vars.discard(target_name)


def _walk_statements(
    stmts: list[ast.stmt],
    *,
    aliases: dict[str, str],
    dynamic_sql_vars: set[str],
    rel_path: str,
    lines: list[str],
    add_draft: Callable[[_FindingDraft], None],
    record_line_secrets: Callable[[int, list[str]], None],
) -> None:
    """Traverse statements in source order with lexically scoped import & path-merged SQL state."""
    for stmt in stmts:
        # 1. Lexical import updates
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local_name = alias.asname or alias.name.split(".")[0]
                aliases[local_name] = alias.name
            continue

        if isinstance(stmt, ast.ImportFrom) and stmt.module:
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{stmt.module}.{alias.name}"
            continue

        # 2. Nested function definitions: decorators, defaults & annotations run in outer scope
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            arg_nodes = (
                *stmt.args.posonlyargs,
                *stmt.args.args,
                *([stmt.args.vararg] if stmt.args.vararg else []),
                *stmt.args.kwonlyargs,
                *([stmt.args.kwarg] if stmt.args.kwarg else []),
            )
            outer_exprs: list[ast.AST] = [
                *stmt.decorator_list,
                *(d for d in (*stmt.args.defaults, *stmt.args.kw_defaults) if d is not None),
                *(a.annotation for a in arg_nodes if a.annotation is not None),
                *([stmt.returns] if stmt.returns is not None else []),
            ]
            for expr in outer_exprs:
                _inspect_calls_in_expr(
                    expr_root=expr,
                    aliases=aliases,
                    dynamic_sql_vars=dynamic_sql_vars,
                    rel_path=rel_path,
                    add_draft=add_draft,
                )
            _walk_statements(
                stmt.body,
                aliases=aliases.copy(),
                dynamic_sql_vars=dynamic_sql_vars.copy(),
                rel_path=rel_path,
                lines=lines,
                add_draft=add_draft,
                record_line_secrets=record_line_secrets,
            )
            continue

        # 3. Class definitions: decorators, bases & metaclass keywords run in outer scope
        if isinstance(stmt, ast.ClassDef):
            class_exprs: list[ast.AST] = [
                *stmt.decorator_list,
                *stmt.bases,
                *(kw.value for kw in stmt.keywords),
            ]
            for expr in class_exprs:
                _inspect_calls_in_expr(
                    expr_root=expr,
                    aliases=aliases,
                    dynamic_sql_vars=dynamic_sql_vars,
                    rel_path=rel_path,
                    add_draft=add_draft,
                )
            _walk_statements(
                stmt.body,
                aliases=aliases.copy(),
                dynamic_sql_vars=dynamic_sql_vars.copy(),
                rel_path=rel_path,
                lines=lines,
                add_draft=add_draft,
                record_line_secrets=record_line_secrets,
            )
            continue

        # 4. Inspect hardcoded framework secrets + non-block expressions on this statement
        secret_hit = _extract_framework_secret_assignment(stmt, lines)
        if secret_hit is not None:
            key_name, _, tokens = secret_hit
            record_line_secrets(stmt.lineno, tokens)
            add_draft(
                _FindingDraft(
                    rule_id="PY_HARDCODED_FRAMEWORK_SECRET",
                    category="auth",
                    severity="high",
                    title=f"Hardcoded Python cryptographic secret '{key_name}'",
                    description=(
                        f"{key_name} in {rel_path} is assigned a hardcoded string literal "
                        "instead of loading from runtime environment config."
                    ),
                    line_number=stmt.lineno,
                    remediation=(
                        "Load session/JWT signing keys via os.environ at runtime and "
                        "rotate any committed key material."
                    ),
                )
            )

        for field_name, field_value in ast.iter_fields(stmt):
            if field_name in {"body", "orelse", "finalbody", "handlers", "cases"}:
                continue
            if isinstance(field_value, ast.AST):
                _inspect_calls_in_expr(
                    expr_root=field_value,
                    aliases=aliases,
                    dynamic_sql_vars=dynamic_sql_vars,
                    rel_path=rel_path,
                    add_draft=add_draft,
                )
            elif isinstance(field_value, list):
                for item in field_value:
                    if isinstance(item, ast.AST):
                        _inspect_calls_in_expr(
                            expr_root=item,
                            aliases=aliases,
                            dynamic_sql_vars=dynamic_sql_vars,
                            rel_path=rel_path,
                            add_draft=add_draft,
                        )

        # 5. Update dynamic SQL variable tracking after inspecting calls on this statement
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            _update_sql_binding(stmt.targets[0].id, stmt.value, dynamic_sql_vars)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            _update_sql_binding(stmt.target.id, stmt.value, dynamic_sql_vars)

        # 6. Path-sensitive control-flow traversal merging SQL bindings across branches
        if isinstance(stmt, ast.If):
            then_vars = dynamic_sql_vars.copy()
            _walk_statements(
                stmt.body,
                aliases=aliases,
                dynamic_sql_vars=then_vars,
                rel_path=rel_path,
                lines=lines,
                add_draft=add_draft,
                record_line_secrets=record_line_secrets,
            )
            else_vars = dynamic_sql_vars.copy()
            if stmt.orelse:
                _walk_statements(
                    stmt.orelse,
                    aliases=aliases,
                    dynamic_sql_vars=else_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )
            dynamic_sql_vars.clear()
            dynamic_sql_vars.update(then_vars | else_vars)
            continue

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            loop_vars = dynamic_sql_vars.copy()
            _walk_statements(
                stmt.body,
                aliases=aliases,
                dynamic_sql_vars=loop_vars,
                rel_path=rel_path,
                lines=lines,
                add_draft=add_draft,
                record_line_secrets=record_line_secrets,
            )
            merged_loop = dynamic_sql_vars | loop_vars
            else_vars = merged_loop.copy()
            if stmt.orelse:
                _walk_statements(
                    stmt.orelse,
                    aliases=aliases,
                    dynamic_sql_vars=else_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )
            dynamic_sql_vars.clear()
            dynamic_sql_vars.update(merged_loop | else_vars)
            continue

        if hasattr(ast, "Try") and (
            isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar))
        ):
            pre_try_vars = dynamic_sql_vars.copy()
            try_vars = pre_try_vars.copy()
            _walk_statements(
                stmt.body,
                aliases=aliases,
                dynamic_sql_vars=try_vars,
                rel_path=rel_path,
                lines=lines,
                add_draft=add_draft,
                record_line_secrets=record_line_secrets,
            )
            else_vars = try_vars.copy()
            if stmt.orelse:
                _walk_statements(
                    stmt.orelse,
                    aliases=aliases,
                    dynamic_sql_vars=else_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )

            handler_union: set[str] = set()
            handler_entry_vars = pre_try_vars | try_vars
            for handler in stmt.handlers:
                if handler.type is not None:
                    _inspect_calls_in_expr(
                        expr_root=handler.type,
                        aliases=aliases,
                        dynamic_sql_vars=handler_entry_vars,
                        rel_path=rel_path,
                        add_draft=add_draft,
                    )
                h_vars = handler_entry_vars.copy()
                _walk_statements(
                    handler.body,
                    aliases=aliases,
                    dynamic_sql_vars=h_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )
                handler_union.update(h_vars)

            merged_try = else_vars | handler_union
            dynamic_sql_vars.clear()
            dynamic_sql_vars.update(merged_try)
            if stmt.finalbody:
                _walk_statements(
                    stmt.finalbody,
                    aliases=aliases,
                    dynamic_sql_vars=dynamic_sql_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )
            continue

        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            has_unconditional_default = any(
                getattr(case, "guard", None) is None
                and isinstance(getattr(case, "pattern", None), ast.MatchAs)
                and getattr(case.pattern, "name", None) is None
                and getattr(case.pattern, "pattern", None) is None
                for case in stmt.cases
            )
            case_union: set[str] = set() if has_unconditional_default else dynamic_sql_vars.copy()
            for case in stmt.cases:
                if case.guard is not None:
                    _inspect_calls_in_expr(
                        expr_root=case.guard,
                        aliases=aliases,
                        dynamic_sql_vars=dynamic_sql_vars,
                        rel_path=rel_path,
                        add_draft=add_draft,
                    )
                c_vars = dynamic_sql_vars.copy()
                _walk_statements(
                    case.body,
                    aliases=aliases,
                    dynamic_sql_vars=c_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )
                case_union.update(c_vars)
            dynamic_sql_vars.clear()
            dynamic_sql_vars.update(case_union)
            continue

        for block_field in ("body", "orelse", "finalbody"):
            sub_stmts = getattr(stmt, block_field, None)
            if isinstance(sub_stmts, list) and sub_stmts:
                _walk_statements(
                    sub_stmts,
                    aliases=aliases,
                    dynamic_sql_vars=dynamic_sql_vars,
                    rel_path=rel_path,
                    lines=lines,
                    add_draft=add_draft,
                    record_line_secrets=record_line_secrets,
                )


def scan_python_ast(files: list[ScannedFile]) -> list[FindingCreate]:
    """Parse Python source files via AST to detect RCE, SQLi, deserialization, and auth flaws."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()

    for scanned_file in files:
        rel_path = scanned_file.rel_path
        if len(rel_path) > _MAX_FILE_PATH_LENGTH or _is_test_file(rel_path):
            continue

        if PurePosixPath(rel_path).suffix.lower() != ".py":
            continue

        try:
            content = scanned_file.abs_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(content, filename=rel_path)
        except (OSError, SyntaxError, RecursionError, ValueError):
            continue

        lines = content.splitlines()
        file_drafts: list[_FindingDraft] = []
        line_secrets: dict[int, list[str]] = {}

        def _add_draft(draft: _FindingDraft, drafts: list[_FindingDraft] = file_drafts) -> None:
            drafts.append(draft)

        def _record_line_secrets(
            line_no: int,
            tokens: list[str],
            secrets_map: dict[int, list[str]] = line_secrets,
        ) -> None:
            secrets_map.setdefault(line_no, []).extend(tokens)

        try:
            _walk_statements(
                tree.body,
                aliases={},
                dynamic_sql_vars=set(),
                rel_path=rel_path,
                lines=lines,
                add_draft=_add_draft,
                record_line_secrets=_record_line_secrets,
            )
        except RecursionError:
            continue

        for draft in file_drafts:
            dedupe_key = (draft.rule_id, rel_path, draft.line_number)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)

            line_txt = lines[draft.line_number - 1] if 1 <= draft.line_number <= len(lines) else ""
            evidence = sanitize_evidence_line(line_txt, line_secrets.get(draft.line_number, ()))
            findings.append(
                FindingCreate(
                    rule_id=draft.rule_id,
                    category=draft.category,
                    severity=draft.severity,
                    title=draft.title[:200],
                    description=draft.description,
                    file_path=rel_path,
                    line_number=draft.line_number,
                    evidence_redacted=evidence,
                    remediation=draft.remediation,
                )
            )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
