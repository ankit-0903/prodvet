import json
import re
import tomllib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from app.redaction import sanitize_evidence_line
from app.schemas import FindingCreate, Severity
from app.walker import ScannedFile

_MAX_FILE_PATH_LENGTH = 4096

_NODE_LOCKFILES = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "npm-shrinkwrap.json",
)
_PYTHON_LOCKFILES = (
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "pdm.lock",
    "requirements.lock",
)
_WILDCARD_SPECS = {"*", "x", "X", "latest", "next", "canary", ">=0.0.0"}
_VERSION_OP_RE = re.compile(r"(?:===|==|~=|>=|<=|!=|<|>|@)")
_REQ_FILE_RE = re.compile(r"^requirements(?:[-_.][A-Za-z0-9_-]+)?\.txt$", re.IGNORECASE)
_INSECURE_HTTP_RE = re.compile(r"\bhttp://[^\s\"']+", re.IGNORECASE)
_PIP_SOURCE_OPTION_RE = re.compile(
    r"^(?:--index-url|--extra-index-url|--find-links|-i|-f)(?:\s+|=)",
    re.IGNORECASE,
)
_RISKY_SCRIPT_RE = re.compile(
    r"(?:\b(?:curl|wget|powershell|pwsh|Invoke-WebRequest)\b|\|\s*(?:sh|bash|zsh)\b)",
    re.IGNORECASE,
)


def _repo_root_from_scanned(scanned: ScannedFile) -> Path | None:
    depth = len(PurePosixPath(scanned.rel_path).parts) - 1
    parents = scanned.abs_path.parents
    if depth < len(parents):
        return parents[depth]
    return None


def _has_lockfile_in_ancestors(
    manifest: ScannedFile,
    lockfile_names: tuple[str, ...],
    seen_rel_paths: set[str],
    *,
    allow_pinned_requirements: bool = False,
) -> bool:
    rel_dir = PurePosixPath(manifest.rel_path).parent
    candidate_rel_dirs: list[PurePosixPath] = [rel_dir]
    while candidate_rel_dirs[-1] != PurePosixPath("."):
        candidate_rel_dirs.append(candidate_rel_dirs[-1].parent)

    for rel_parent in candidate_rel_dirs:
        prefix = "" if rel_parent == PurePosixPath(".") else f"{rel_parent.as_posix()}/"
        for lock_name in lockfile_names:
            if f"{prefix}{lock_name}" in seen_rel_paths:
                return True

    # Also inspect the extracted directory on disk in case large lockfiles (> walker limit) exist.
    repo_root = _repo_root_from_scanned(manifest)
    current_dir = manifest.abs_path.parent
    while True:
        for lock_name in lockfile_names:
            if (current_dir / lock_name).is_file():
                return True
        if allow_pinned_requirements:
            try:
                for entry in current_dir.iterdir():
                    if entry.is_file() and _REQ_FILE_RE.match(entry.name):
                        return True
            except OSError:
                pass
        if repo_root is None or current_dir == repo_root or current_dir.parent == current_dir:
            break
        current_dir = current_dir.parent

    return False


def _find_line_number(lines: list[str], needle: str) -> int | None:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return None


def _audit_package_json(
    manifest: ScannedFile,
    seen_rel_paths: set[str],
    add_finding: Callable[..., None],
) -> None:
    try:
        raw_text = manifest.abs_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    lines = raw_text.splitlines()
    try:
        data = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError):
        add_finding(
            rule_id="DEP_INVALID_MANIFEST",
            severity="low",
            title="Malformed or deeply nested package.json cannot be parsed",
            description=(
                "package.json contains invalid JSON syntax or exceeds parser recursion bounds "
                "and could not be audited."
            ),
            file_path=manifest.rel_path,
            line_number=1,
            evidence=sanitize_evidence_line(lines[0] if lines else manifest.rel_path),
            remediation="Fix the JSON structure in package.json so tooling can validate deps.",
        )
        return

    if not isinstance(data, dict):
        return

    dep_sections = ("dependencies", "devDependencies", "optionalDependencies")
    has_declared_deps = any(
        isinstance(data.get(section), dict) and len(data[section]) > 0 for section in dep_sections
    )

    if has_declared_deps and not _has_lockfile_in_ancestors(
        manifest, _NODE_LOCKFILES, seen_rel_paths
    ):
        add_finding(
            rule_id="DEP_MISSING_LOCKFILE",
            severity="medium",
            title="Node package manifest has no matching lockfile",
            description=(
                f"{manifest.rel_path} declares dependencies without a committed lockfile "
                "(package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock)."
            ),
            file_path=manifest.rel_path,
            line_number=1,
            evidence=sanitize_evidence_line(manifest.rel_path),
            remediation=(
                "Generate and commit a deterministic lockfile (for example via npm install) to "
                "pin transitive dependency versions."
            ),
        )

    for section in dep_sections:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg_name, raw_spec in deps.items():
            if not isinstance(pkg_name, str) or not isinstance(raw_spec, str):
                continue
            spec = raw_spec.strip()
            if spec.startswith("workspace:"):
                continue

            line_num = _find_line_number(lines, f'"{pkg_name}"')
            snippet = lines[line_num - 1] if line_num else f'"{pkg_name}": "{spec}"'

            if spec in _WILDCARD_SPECS:
                add_finding(
                    rule_id="DEP_WILDCARD_VERSION",
                    severity="high",
                    title=f"Unpinned wildcard/floating version for {pkg_name[:64]}",
                    description=(
                        f"{pkg_name} in {section} uses '{spec}', allowing breaking or "
                        "malicious major version upgrades on install."
                    ),
                    file_path=manifest.rel_path,
                    line_number=line_num,
                    evidence=sanitize_evidence_line(snippet),
                    remediation=(
                        f"Pin {pkg_name} to an explicit semver range (for example ^x.y.z) and "
                        "update the lockfile."
                    ),
                )
            elif _INSECURE_HTTP_RE.search(spec):
                add_finding(
                    rule_id="DEP_INSECURE_REGISTRY_URL",
                    severity="high",
                    title=f"Plaintext http:// dependency source for {pkg_name[:64]}",
                    description=(
                        f"{pkg_name} resolves from an unencrypted http:// URL, risking "
                        "package tampering in transit."
                    ),
                    file_path=manifest.rel_path,
                    line_number=line_num,
                    evidence=sanitize_evidence_line(snippet),
                    remediation="Switch the dependency URL to https:// or a verified registry.",
                )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook_name in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook_name)
            if isinstance(cmd, str) and _RISKY_SCRIPT_RE.search(cmd):
                line_num = _find_line_number(lines, f'"{hook_name}"')
                snippet = lines[line_num - 1] if line_num else f'"{hook_name}": "{cmd}"'
                add_finding(
                    rule_id="DEP_RISKY_LIFECYCLE_SCRIPT",
                    severity="high",
                    title=f"Install lifecycle script '{hook_name}' executes remote/shell download",
                    description=(
                        f"{manifest.rel_path} runs a network download or shell pipeline inside "
                        f"scripts.{hook_name}, which executes automatically during npm install."
                    ),
                    file_path=manifest.rel_path,
                    line_number=line_num,
                    evidence=sanitize_evidence_line(snippet),
                    remediation=(
                        "Audit install hooks, remove remote curl/wget/shell scripts, and run "
                        "builds with --ignore-scripts in CI where possible."
                    ),
                )


def _audit_requirements_txt(
    manifest: ScannedFile,
    add_finding: Callable[..., None],
) -> None:
    try:
        raw_text = manifest.abs_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    for line_number, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.split("#", maxsplit=1)[0].strip()
        if not stripped:
            continue

        if _PIP_SOURCE_OPTION_RE.match(stripped):
            if _INSECURE_HTTP_RE.search(stripped):
                add_finding(
                    rule_id="DEP_INSECURE_REGISTRY_URL",
                    severity="high",
                    title="Plaintext http:// package index in requirements file",
                    description=(
                        "Python requirements option configures an unencrypted http:// package "
                        "index or find-links URL."
                    ),
                    file_path=manifest.rel_path,
                    line_number=line_number,
                    evidence=sanitize_evidence_line(raw_line),
                    remediation="Switch package index URLs to https:// with hash verification.",
                )
            continue

        if stripped.startswith(("-", ".")):
            continue

        if _INSECURE_HTTP_RE.search(stripped):
            add_finding(
                rule_id="DEP_INSECURE_REGISTRY_URL",
                severity="high",
                title="Plaintext http:// package source in requirements file",
                description="Python dependency file references an unencrypted http:// package URL.",
                file_path=manifest.rel_path,
                line_number=line_number,
                evidence=sanitize_evidence_line(raw_line),
                remediation="Use https:// package index URLs with integrity hashes.",
            )
            continue

        req_core = stripped.split(";", maxsplit=1)[0].strip()
        if "==*" in req_core.replace(" ", ""):
            add_finding(
                rule_id="DEP_WILDCARD_VERSION",
                severity="high",
                title="Wildcard version constraint in Python requirements",
                description=f"Requirement '{req_core[:80]}' uses an unrestricted wildcard version.",
                file_path=manifest.rel_path,
                line_number=line_number,
                evidence=sanitize_evidence_line(raw_line),
                remediation="Pin an explicit package version constraint (== or ~=).",
            )
        elif not _VERSION_OP_RE.search(req_core):
            add_finding(
                rule_id="DEP_UNPINNED_REQUIREMENT",
                severity="medium",
                title="Unpinned Python dependency without version constraint",
                description=(
                    f"Requirement '{req_core[:80]}' specifies no version bound, making builds "
                    "non-reproducible."
                ),
                file_path=manifest.rel_path,
                line_number=line_number,
                evidence=sanitize_evidence_line(raw_line),
                remediation="Add explicit version constraints (e.g. package==x.y.z) and lockfiles.",
            )


def _audit_pep508_list(
    dep_list: object,
    manifest: ScannedFile,
    lines: list[str],
    add_finding: Callable[..., None],
) -> bool:
    """Audit a PEP 508 dependency list across project, optional, and group tables."""
    if not isinstance(dep_list, list):
        return False

    has_any = False
    for raw_dep in dep_list:
        if not isinstance(raw_dep, str):
            continue
        has_any = True
        core = raw_dep.split(";", maxsplit=1)[0].strip()
        if not core:
            continue
        line_num = _find_line_number(lines, core)
        snippet = lines[line_num - 1] if line_num else raw_dep
        if _INSECURE_HTTP_RE.search(core):
            add_finding(
                rule_id="DEP_INSECURE_REGISTRY_URL",
                severity="high",
                title="Plaintext http:// package source in pyproject.toml",
                description="pyproject.toml dependency uses an unencrypted http:// URL.",
                file_path=manifest.rel_path,
                line_number=line_num,
                evidence=sanitize_evidence_line(snippet),
                remediation="Use https:// for all package URLs.",
            )
        elif "==*" in core.replace(" ", ""):
            add_finding(
                rule_id="DEP_WILDCARD_VERSION",
                severity="high",
                title="Wildcard version constraint in pyproject.toml",
                description=f"Dependency '{core[:80]}' uses an unrestricted wildcard.",
                file_path=manifest.rel_path,
                line_number=line_num,
                evidence=sanitize_evidence_line(snippet),
                remediation="Pin a concrete package version constraint and lockfile.",
            )
        elif not _VERSION_OP_RE.search(core):
            add_finding(
                rule_id="DEP_UNPINNED_REQUIREMENT",
                severity="medium",
                title="Unpinned dependency in pyproject.toml",
                description=f"Dependency '{core[:80]}' omits any version constraint.",
                file_path=manifest.rel_path,
                line_number=line_num,
                evidence=sanitize_evidence_line(snippet),
                remediation="Specify a minimum/compatible version constraint and lockfile.",
            )
    return has_any


def _audit_poetry_table(
    poetry_deps: object,
    table_label: str,
    manifest: ScannedFile,
    lines: list[str],
    add_finding: Callable[..., None],
) -> bool:
    """Audit a Poetry dependency dictionary supporting both string and inline-table specs."""
    if not isinstance(poetry_deps, dict):
        return False

    has_any = False
    for pkg_name, raw_spec in poetry_deps.items():
        if not isinstance(pkg_name, str) or pkg_name.lower() == "python":
            continue
        has_any = True
        line_num = _find_line_number(lines, pkg_name)
        fallback = f"{pkg_name} = {raw_spec!r}"
        snippet = lines[line_num - 1] if line_num else fallback

        if isinstance(raw_spec, dict):
            url_val = raw_spec.get("url") or raw_spec.get("git")
            if isinstance(url_val, str) and _INSECURE_HTTP_RE.search(url_val):
                add_finding(
                    rule_id="DEP_INSECURE_REGISTRY_URL",
                    severity="high",
                    title=f"Plaintext http:// source for Poetry package {pkg_name[:64]}",
                    description=f"{pkg_name} in {table_label} uses an unencrypted http:// URL.",
                    file_path=manifest.rel_path,
                    line_number=line_num,
                    evidence=sanitize_evidence_line(snippet),
                    remediation="Switch package/git URLs to https://.",
                )

        version = raw_spec.get("version") if isinstance(raw_spec, dict) else raw_spec
        if isinstance(version, str) and version.strip() in _WILDCARD_SPECS:
            cleaned_ver = version.strip()
            add_finding(
                rule_id="DEP_WILDCARD_VERSION",
                severity="high",
                title=f"Wildcard Poetry dependency version for {pkg_name[:64]}",
                description=f"{pkg_name} uses '{cleaned_ver}' in {table_label}.",
                file_path=manifest.rel_path,
                line_number=line_num,
                evidence=sanitize_evidence_line(snippet),
                remediation=f"Pin {pkg_name} to an explicit semver constraint.",
            )
    return has_any


def _audit_pyproject(
    manifest: ScannedFile,
    seen_rel_paths: set[str],
    add_finding: Callable[..., None],
) -> None:
    try:
        raw_text = manifest.abs_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    lines = raw_text.splitlines()
    try:
        data = tomllib.loads(raw_text)
    except (tomllib.TOMLDecodeError, RecursionError):
        add_finding(
            rule_id="DEP_INVALID_MANIFEST",
            severity="low",
            title="Malformed or deeply nested pyproject.toml cannot be parsed",
            description="pyproject.toml contains invalid TOML syntax or exceeds parser depth.",
            file_path=manifest.rel_path,
            line_number=1,
            evidence=sanitize_evidence_line(lines[0] if lines else manifest.rel_path),
            remediation="Fix the syntax or nesting in pyproject.toml.",
        )
        return

    if not isinstance(data, dict):
        return

    has_deps = False
    project_tbl = data.get("project")
    if isinstance(project_tbl, dict):
        if _audit_pep508_list(project_tbl.get("dependencies"), manifest, lines, add_finding):
            has_deps = True
        opt_deps = project_tbl.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_deps in opt_deps.values():
                if _audit_pep508_list(group_deps, manifest, lines, add_finding):
                    has_deps = True

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_deps in dep_groups.values():
            if _audit_pep508_list(group_deps, manifest, lines, add_finding):
                has_deps = True

    tool_tbl = data.get("tool")
    poetry_tbl = tool_tbl.get("poetry") if isinstance(tool_tbl, dict) else None
    if isinstance(poetry_tbl, dict):
        if _audit_poetry_table(
            poetry_tbl.get("dependencies"),
            "tool.poetry.dependencies",
            manifest,
            lines,
            add_finding,
        ):
            has_deps = True
        if _audit_poetry_table(
            poetry_tbl.get("dev-dependencies"),
            "tool.poetry.dev-dependencies",
            manifest,
            lines,
            add_finding,
        ):
            has_deps = True
        poetry_groups = poetry_tbl.get("group")
        if isinstance(poetry_groups, dict):
            for group_name, group_tbl in poetry_groups.items():
                if isinstance(group_tbl, dict) and _audit_poetry_table(
                    group_tbl.get("dependencies"),
                    f"tool.poetry.group.{group_name}.dependencies",
                    manifest,
                    lines,
                    add_finding,
                ):
                    has_deps = True

    if has_deps and not _has_lockfile_in_ancestors(
        manifest, _PYTHON_LOCKFILES, seen_rel_paths, allow_pinned_requirements=True
    ):
        add_finding(
            rule_id="DEP_MISSING_LOCKFILE",
            severity="low",
            title="Python pyproject.toml has no matching lockfile",
            description=(
                f"{manifest.rel_path} declares Python dependencies without uv.lock, poetry.lock, "
                "pdm.lock, or a requirements*.txt file."
            ),
            file_path=manifest.rel_path,
            line_number=1,
            evidence=sanitize_evidence_line(manifest.rel_path),
            remediation="Commit a lockfile (uv.lock or poetry.lock) for deterministic installs.",
        )


def scan_dependencies(files: list[ScannedFile]) -> list[FindingCreate]:
    """Audit Node and Python dependency manifests for lockfile hygiene and unsafe version specs."""
    findings: list[FindingCreate] = []
    seen_keys: set[tuple[str, str, int | None]] = set()
    seen_rel_paths = {item.rel_path for item in files}

    def add_finding(
        *,
        rule_id: str,
        severity: Severity,
        title: str,
        description: str,
        file_path: str,
        line_number: int | None,
        evidence: str,
        remediation: str,
    ) -> None:
        dedupe_key = (rule_id, file_path, line_number)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        findings.append(
            FindingCreate(
                rule_id=rule_id,
                category="dependencies",
                severity=severity,
                title=title[:200],
                description=description,
                file_path=file_path,
                line_number=line_number,
                evidence_redacted=evidence,
                remediation=remediation,
            )
        )

    for scanned_file in files:
        rel_path = scanned_file.rel_path
        if len(rel_path) > _MAX_FILE_PATH_LENGTH:
            continue

        filename = PurePosixPath(rel_path).name
        filename_lower = filename.lower()

        if filename_lower == "package.json":
            _audit_package_json(scanned_file, seen_rel_paths, add_finding)
        elif filename_lower == "pyproject.toml":
            _audit_pyproject(scanned_file, seen_rel_paths, add_finding)
        elif _REQ_FILE_RE.match(filename):
            _audit_requirements_txt(scanned_file, add_finding)

    findings.sort(key=lambda item: (item.file_path, item.line_number or 0, item.rule_id))
    return findings
