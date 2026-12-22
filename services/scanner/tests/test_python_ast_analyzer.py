from pathlib import Path

from app.analyzers import scan_python_ast
from app.scanner import scan_directory
from app.walker import walk_source_files


def test_scan_python_ast_detects_rce_sqli_deserialization_and_weak_auth(tmp_path: Path) -> None:
    (tmp_path / "backend.py").write_text(
        "\n".join(
            [
                "import os",
                "import pickle",
                "import subprocess as sp",
                "from subprocess import run as sp_run",
                "import jwt as pyjwt",
                "import yaml",
                "from sqlalchemy import text",
                "",
                'SECRET_KEY = "flask_hardcoded_signing_key_998877"',
                'app.config["JWT_SECRET_KEY"] = "jwt_hardcoded_secret_112233"',
                "",
                "def run_unsafe(expr: str, user_id: str, raw_yaml: str, tok: str) -> None:",
                "    eval(expr)",
                '    os.system(f"echo {expr}")',
                '    sp_run(f"ls {expr}", shell=True)',
                "    pickle.loads(raw_yaml.encode())",
                "    yaml.load(raw_yaml, Loader=yaml.Loader)",
                '    pyjwt.decode(tok, options={"verify_signature": False})',
                '    pyjwt.decode(tok, "k", algorithms=["HS256", "none"])',
                '    query = f"SELECT * FROM users WHERE id = {user_id}"',
                "    cursor.execute(query)",
                '    session.execute(text("DELETE FROM items WHERE owner = " + user_id))',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_python_ast(walk_source_files(tmp_path))
    rules = {item.rule_id for item in findings}

    assert {
        "PY_HARDCODED_FRAMEWORK_SECRET",
        "PY_DYNAMIC_EVAL_EXEC",
        "PY_COMMAND_INJECTION",
        "PY_UNSAFE_DESERIALIZATION",
        "PY_WEAK_JWT_VERIFICATION",
        "PY_SQL_INJECTION",
    } == rules

    serialized = "\n".join(item.evidence_redacted or "" for item in findings)
    assert "flask_hardcoded_signing_key_998877" not in serialized
    assert "jwt_hardcoded_secret_112233" not in serialized


def test_scan_python_ast_allows_safe_alternatives_and_bad_syntax(tmp_path: Path) -> None:
    (tmp_path / "safe_app.py").write_text(
        "\n".join(
            [
                "import ast",
                "import json",
                "import os",
                "import subprocess",
                "import jwt",
                "import yaml",
                "from yaml import SafeLoader",
                "",
                'SECRET_KEY = os.environ["SECRET_KEY"]',
                "",
                "def safe_handler(raw: str, user_id: str, token: str) -> None:",
                "    parsed = ast.literal_eval(raw)",
                "    data = json.loads(raw)",
                '    subprocess.run(["ls", "-la"], shell=False, check=True)',
                "    doc1 = yaml.safe_load(raw)",
                "    doc2 = yaml.load(raw, SafeLoader)",
                '    claims = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])',
                '    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                '    query = "SELECT id FROM items"',
                "    cursor.execute(query)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "broken_syntax.py").write_text("def incomplete(:\n", encoding="utf-8")

    findings = scan_python_ast(walk_source_files(tmp_path))
    assert findings == []


def test_scan_python_ast_isolates_sql_variables_per_function_scope_and_integrates(
    tmp_path: Path,
) -> None:
    (tmp_path / "scoped.py").write_text(
        "\n".join(
            [
                "def unsafe_fn(name: str) -> None:",
                "    q = \"SELECT * FROM users WHERE name = '%s'\" % name",
                "    cursor.execute(q)",
                "",
                "def safe_fn() -> None:",
                '    q = "SELECT count(*) FROM users"',
                "    cursor.execute(q)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path, owner="ankit-0903", repo="py-scoped")
    sql_findings = [item for item in result.findings if item.rule_id == "PY_SQL_INJECTION"]
    assert len(sql_findings) == 1
    assert sql_findings[0].line_number == 3


def test_scan_python_ast_regression_pr31_edge_cases(tmp_path: Path) -> None:
    # 1. Lexical import scoping + function decorators/defaults inspected in enclosing scope
    (tmp_path / "scopes_and_imports.py").write_text(
        "\n".join(
            [
                "import os",
                "def run_shell():",
                "    import subprocess as runner",
                '    runner.run("id", shell=True)',
                "",
                "def safe_json():",
                "    import json as runner",
                '    return runner.dumps({"ok": True})',
                "",
                "def outer():",
                "    if True:",
                "        def inner(val=os.system('whoami')):",
                '            q = f"SELECT * FROM t WHERE a={val}"',
                "            return q",
                '    q = "SELECT 1"',
                "    cursor.execute(q)",
                "",
                "def multiline_and_aliases(x: str) -> None:",
                '    q_direct = f"""\\nSELECT\\n  * FROM users WHERE id = {x}"""',
                "    q_alias = q_direct",
                "    cursor.execute(q_alias)",
                '    cursor.execute(f"""\\nUPDATE\\n users SET active=1 WHERE id={x}""")',
                '    q_rebound = f"SELECT * FROM users WHERE id={x}"',
                '    q_rebound = "SELECT id FROM users WHERE id=%s"',
                "    cursor.execute(q_rebound, (x,))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Implicitly concatenated secret + mixed statement on same line + 1500+ AST add chain
    deep_chain = '"SELECT " + ' + " + ".join(f'"{i}"' for i in range(1500))
    (tmp_path / "secrets_and_depth.py").write_text(
        "\n".join(
            [
                'app.config["SECRET_KEY"] = "deployment_" "signing_975318642"; eval(user_expr)',
                f"long_sql = {deep_chain}",
                "cursor.execute(long_sql)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_python_ast(walk_source_files(tmp_path))

    # Lexical import + defaults + SQL scoping assertions
    by_rule_line = {(item.file_path, item.rule_id, item.line_number) for item in findings}
    assert ("scopes_and_imports.py", "PY_COMMAND_INJECTION", 4) in by_rule_line
    assert ("scopes_and_imports.py", "PY_COMMAND_INJECTION", 12) in by_rule_line
    assert ("scopes_and_imports.py", "PY_SQL_INJECTION", 21) in by_rule_line
    assert ("scopes_and_imports.py", "PY_SQL_INJECTION", 22) in by_rule_line
    # Nested q must not taint line 16, and rebound safe q_rebound must not taint line 25
    assert ("scopes_and_imports.py", "PY_SQL_INJECTION", 16) not in by_rule_line
    assert ("scopes_and_imports.py", "PY_SQL_INJECTION", 25) not in by_rule_line

    # Implicitly concatenated secret must be masked across ALL findings on line 1
    mixed_findings = [item for item in findings if item.file_path == "secrets_and_depth.py"]
    assert {item.rule_id for item in mixed_findings} == {
        "PY_HARDCODED_FRAMEWORK_SECRET",
        "PY_DYNAMIC_EVAL_EXEC",
    }
    for item in mixed_findings:
        evidence = item.evidence_redacted or ""
        assert "deployment_" not in evidence
        assert "signing_975318642" not in evidence


def test_scan_python_ast_covers_keyword_ends_annotations_try_finally_and_branches(
    tmp_path: Path,
) -> None:
    (tmp_path / "control_flow_and_exprs.py").write_text(
        "\n".join(
            [
                "def keyword_at_end(val: str) -> None:",
                '    cursor.execute(f"SELECT {val}")',
                '    q = f"SELECT {val}"',
                "    cursor.execute(q)",
                "",
                "def try_finally_sqli(x: str) -> None:",
                '    q = "SELECT 1"',
                "    try:",
                "        pass",
                "    except Exception:",
                '        q = f"SELECT * FROM t WHERE id={x}"',
                "    finally:",
                "        cursor.execute(q)",
                "",
                "def optional_static_sqli(x: str, use_static: bool) -> None:",
                '    q = f"SELECT * FROM t WHERE id={x}"',
                "    if use_static:",
                '        q = "SELECT 1"',
                "    cursor.execute(q)",
                "",
                "def expr_positions(a: eval(expr1)) -> eval(expr2):",
                "    match a:",
                "        case _ if eval(expr3):",
                "            pass",
                "    try:",
                "        pass",
                "    except eval(expr4):",
                "        pass",
                "",
                "class Meta(metaclass=eval(expr5)):",
                "    pass",
                "",
                'SECRET_KEY = "binop_secret_" + "value_12345678"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_python_ast(walk_source_files(tmp_path))
    by_rule_line = {(item.rule_id, item.line_number) for item in findings}

    assert ("PY_SQL_INJECTION", 2) in by_rule_line
    assert ("PY_SQL_INJECTION", 4) in by_rule_line
    assert ("PY_SQL_INJECTION", 13) in by_rule_line
    assert ("PY_SQL_INJECTION", 19) in by_rule_line

    eval_lines = {item.line_number for item in findings if item.rule_id == "PY_DYNAMIC_EVAL_EXEC"}
    assert {21, 23, 27, 30} <= eval_lines

    secret_findings = [item for item in findings if item.rule_id == "PY_HARDCODED_FRAMEWORK_SECRET"]
    assert len(secret_findings) == 1
    evidence = secret_findings[0].evidence_redacted or ""
    assert "binop_secret_" not in evidence
    assert "value_12345678" not in evidence
