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
