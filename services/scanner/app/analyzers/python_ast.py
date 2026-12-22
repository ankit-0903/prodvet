import ast
from collections.abc import Callable
from pathlib import PurePosixPath

from app.redaction import is_placeholder_value, sanitize_evidence_line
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
_SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "alter ", "with ")


def _is_test_file(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    lower_parts = {part.lower() for part in posix.parts[:-1]}
    if lower_parts & {"tests", "test", "__tests__", "spec"}:
        return True
    name_lower = posix.name.lower()
    return name_lower.startswith("test_") or name_lower.endswith("_test.py")


def _build_import_aliases(tree: ast.Module) -> dict[str, str]:
    """Map local imported names to qualified `module.symbol` names."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                aliases[local_name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"
    return aliases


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


def _has_dynamic_sql_expression(node: ast.AST, dynamic_vars: set[str]) -> bool:
    """Return True if node builds a SQL query dynamically via interpolation or concatenation."""
    if isinstance(node, ast.Name):
        return node.id in dynamic_vars

    if isinstance(node, ast.JoinedStr):
        # Flag f-strings containing at least one runtime expression, or SQL-looking f-strings
        has_expr = any(isinstance(v, ast.FormattedValue) for v in node.values)
        return has_expr

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left_str = _const_str(node.left)
        return left_str is not None or isinstance(node.left, ast.JoinedStr)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _contains_dynamic_part(node)

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _const_str(node.func.value) is not None or isinstance(node.func.value, ast.Name)

    return False


def _contains_dynamic_part(node: ast.AST) -> bool:
    """Check whether an additive string expression mixes literals and non-constant expressions."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _contains_dynamic_part(node.left) or _contains_dynamic_part(node.right)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return False
    return True


def _looks_like_sql_string(node: ast.AST) -> bool:
    """Check whether node textually starts with or contains common SQL query verbs."""
    pieces: list[str] = []
    for sub in ast.walk(node):
        s = _const_str(sub)
        if s:
            pieces.append(s.lower())
    joined = " ".join(pieces)
    return any(kw in joined for kw in _SQL_KEYWORDS)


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


def _collect_dynamic_sql_vars(scope_nodes: list[ast.stmt]) -> set[str]:
    """Collect variable names assigned dynamic SQL-like strings inside a single scope."""
    dynamic_vars: set[str] = set()
    for stmt in scope_nodes:
        for sub in ast.walk(stmt):
            if (
                isinstance(sub, ast.Assign)
                and len(sub.targets) == 1
                and isinstance(sub.targets[0], ast.Name)
            ):
                if _looks_like_sql_string(sub.value) and _has_dynamic_sql_expression(
                    sub.value, dynamic_vars
                ):
                    dynamic_vars.add(sub.targets[0].id)
            elif (
                isinstance(sub, ast.AnnAssign)
                and isinstance(sub.target, ast.Name)
                and sub.value is not None
            ):
                if _looks_like_sql_string(sub.value) and _has_dynamic_sql_expression(
                    sub.value, dynamic_vars
                ):
                    dynamic_vars.add(sub.target.id)
    return dynamic_vars


def _iter_scope_blocks(tree: ast.Module) -> list[list[ast.AST]]:
    """Group AST nodes by enclosing function/class scope so local SQL var names stay scoped."""
    scopes: list[list[ast.AST]] = []

    def _collect_block(stmts: list[ast.stmt]) -> None:
        own_nodes: list[ast.AST] = []
        stack: list[ast.AST] = list(stmts)
        while stack:
            item = stack.pop()
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _collect_block(item.body)
                continue
            own_nodes.append(item)
            for child in ast.iter_child_nodes(item):
                stack.append(child)
        if own_nodes:
            scopes.append(own_nodes)

    _collect_block(tree.body)
    return scopes


def _audit_ast_node(
    *,
    node: ast.AST,
    aliases: dict[str, str],
    dynamic_sql_vars: set[str],
    rel_path: str,
    lines: list[str],
    add_finding: Callable[..., None],
) -> None:
    """Inspect a single Python AST statement/expression node for security anti-patterns."""
    # 1. Hardcoded Flask/Django SECRET_KEY and JWT_SECRET_KEY literals
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
        secret_str = _const_str(node.value)
        if secret_str is not None and not is_placeholder_value(secret_str):
            for target in node.targets:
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
                    ln = node.lineno
                    line_txt = lines[ln - 1] if ln <= len(lines) else ""
                    add_finding(
                        rule_id="PY_HARDCODED_FRAMEWORK_SECRET",
                        category="auth",
                        severity="high",
                        title=f"Hardcoded Python cryptographic secret '{matched_key}'",
                        description=(
                            f"{matched_key} in {rel_path} is assigned a hardcoded string "
                            "literal instead of loading from runtime environment config."
                        ),
                        file_path=rel_path,
                        line_number=ln,
                        line_text=line_txt,
                        extra_secrets=[secret_str],
                        remediation=(
                            "Load session/JWT signing keys via os.environ at runtime and "
                            "rotate any committed key material."
                        ),
                    )
        return

    if isinstance(node, ast.AnnAssign) and node.value is not None:
        secret_str = _const_str(node.value)
        if (
            isinstance(node.target, ast.Name)
            and node.target.id in _FRAMEWORK_SECRET_KEYS
            and secret_str is not None
            and not is_placeholder_value(secret_str)
        ):
            ln = node.lineno
            line_txt = lines[ln - 1] if ln <= len(lines) else ""
            add_finding(
                rule_id="PY_HARDCODED_FRAMEWORK_SECRET",
                category="auth",
                severity="high",
                title=f"Hardcoded Python cryptographic secret '{node.target.id}'",
                description=(
                    f"{node.target.id} in {rel_path} is assigned a hardcoded string literal."
                ),
                file_path=rel_path,
                line_number=ln,
                line_text=line_txt,
                extra_secrets=[secret_str],
                remediation="Load signing keys from runtime environment variables.",
            )
        return

    if not isinstance(node, ast.Call):
        return

    ln = node.lineno
    line_txt = lines[ln - 1] if ln <= len(lines) else ""
    qualified = _resolve_qualified_call(node.func, aliases)
    leaf_name = qualified.split(".")[-1] if qualified else ""

    # 2. eval(...) / exec(...)
    if qualified in {"eval", "exec"}:
        add_finding(
            rule_id="PY_DYNAMIC_EVAL_EXEC",
            category="architecture",
            severity="critical",
            title=f"Dynamic Python code execution via {qualified}()",
            description=(
                f"Calling {qualified}() executes arbitrary strings as Python code, risking "
                "remote code execution if untrusted data reaches it."
            ),
            file_path=rel_path,
            line_number=ln,
            line_text=line_txt,
            remediation=(
                "Replace eval/exec with ast.literal_eval for structured literals or explicit "
                "dispatch tables."
            ),
        )
        return

    # 3. Command injection via os.system / os.popen / subprocess(..., shell=True)
    if qualified in {f"os.{name}" for name in _OS_SHELL_CALLS}:
        add_finding(
            rule_id="PY_COMMAND_INJECTION",
            category="architecture",
            severity="critical",
            title=f"OS shell invocation via {qualified}()",
            description=(
                f"{qualified}() executes a string in a subshell, enabling shell command "
                "injection when inputs are interpolated."
            ),
            file_path=rel_path,
            line_number=ln,
            line_text=line_txt,
            remediation="Use subprocess.run([...], shell=False) with an argument list.",
        )
        return

    if any(qualified == f"subprocess.{fn}" for fn in _SUBPROCESS_CALLS):
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        if leaf_name in {"getoutput", "getstatusoutput"} or (
            "shell" in kw_map and _const_bool(kw_map["shell"]) is True
        ):
            add_finding(
                rule_id="PY_COMMAND_INJECTION",
                category="architecture",
                severity="critical",
                title=f"Subprocess command executed with shell=True ({qualified})",
                description=(
                    f"{qualified}() executes commands via the system shell, exposing command "
                    "injection risks."
                ),
                file_path=rel_path,
                line_number=ln,
                line_text=line_txt,
                remediation=(
                    "Pass commands as a list of arguments and set shell=False (the default)."
                ),
            )
            return

    # 4. Unsafe deserialization (pickle / marshal / yaml.load without SafeLoader)
    mod_prefix = qualified.split(".")[0] if "." in qualified else ""
    if mod_prefix in _PICKLE_MODULES and leaf_name in _PICKLE_LOAD_CALLS:
        add_finding(
            rule_id="PY_UNSAFE_DESERIALIZATION",
            category="architecture",
            severity="critical",
            title=f"Unsafe binary deserialization via {qualified}()",
            description=(
                f"{qualified}() can execute arbitrary Python objects during deserialization "
                "of untrusted payloads."
            ),
            file_path=rel_path,
            line_number=ln,
            line_text=line_txt,
            remediation="Use JSON or Pydantic validation instead of pickle/marshal.",
        )
        return

    if qualified in {"yaml.unsafe_load", "yaml.load"}:
        if qualified == "yaml.unsafe_load":
            is_safe_yaml = False
        else:
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            loader_node = kw_map.get("Loader") or (node.args[1] if len(node.args) >= 2 else None)
            is_safe_yaml = loader_node is not None and _is_safe_yaml_loader_node(
                loader_node, aliases
            )
        if not is_safe_yaml:
            add_finding(
                rule_id="PY_UNSAFE_DESERIALIZATION",
                category="architecture",
                severity="high",
                title="Unsafe YAML deserialization without SafeLoader",
                description=(
                    "yaml.load() without SafeLoader or CSafeLoader can construct arbitrary "
                    "Python objects from untrusted YAML documents."
                ),
                file_path=rel_path,
                line_number=ln,
                line_text=line_txt,
                remediation="Replace yaml.load(...) with yaml.safe_load(...) cleanly.",
            )
            return

    # 5. Weak JWT signature verification
    if qualified == "jwt.decode" or (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "decode"
        and "jwt" in qualified.lower()
    ):
        jwt_reason = _jwt_call_has_weak_verification(node)
        if jwt_reason:
            add_finding(
                rule_id="PY_WEAK_JWT_VERIFICATION",
                category="auth",
                severity="critical",
                title="Weak or disabled JWT signature verification",
                description=f"{jwt_reason} in {rel_path}.",
                file_path=rel_path,
                line_number=ln,
                line_text=line_txt,
                remediation=(
                    "Require cryptographic signature verification and restrict algorithms to "
                    "explicitly expected values such as ['HS256'] or ['RS256']."
                ),
            )
            return

    # 6. SQL injection in execute / executemany / raw / sqlalchemy.text
    is_db_exec = (
        isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_EXECUTE_METHODS
    ) or qualified in {"sqlalchemy.text", "sqlalchemy.sql.text"}
    if is_db_exec and node.args:
        sql_arg = node.args[0]
        if _has_dynamic_sql_expression(sql_arg, dynamic_sql_vars) and (
            isinstance(sql_arg, ast.Name) or _looks_like_sql_string(sql_arg)
        ):
            add_finding(
                rule_id="PY_SQL_INJECTION",
                category="database",
                severity="critical",
                title="Dynamic string interpolation in SQL query execution",
                description=(
                    "SQL statement is constructed using f-strings, %-formatting, .format(), "
                    "or string concatenation instead of bind parameters."
                ),
                file_path=rel_path,
                line_number=ln,
                line_text=line_txt,
                remediation=(
                    "Use parameterized queries (bind placeholders) instead of formatting user "
                    "values into SQL strings."
                ),
            )


def _audit_module(
    *,
    tree: ast.Module,
    rel_path: str,
    lines: list[str],
    add_finding: Callable[..., None],
) -> None:
    aliases = _build_import_aliases(tree)

    for scope_nodes in _iter_scope_blocks(tree):
        scope_stmts = [n for n in scope_nodes if isinstance(n, ast.stmt)]
        dynamic_sql_vars = _collect_dynamic_sql_vars(scope_stmts)
        for node in scope_nodes:
            _audit_ast_node(
                node=node,
                aliases=aliases,
                dynamic_sql_vars=dynamic_sql_vars,
                rel_path=rel_path,
                lines=lines,
                add_finding=add_finding,
            )


def scan_python_ast(files: list[ScannedFile]) -> list[FindingCreate]:
    """Parse Python source files via AST to detect RCE, SQLi, deserialization, and auth flaws."""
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
        extra_secrets: list[str] | None = None,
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
                evidence_redacted=sanitize_evidence_line(line_text, extra_secrets or ()),
                remediation=remediation,
            )
        )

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

        _audit_module(
            tree=tree,
            rel_path=rel_path,
            lines=content.splitlines(),
            add_finding=_add,
        )

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
