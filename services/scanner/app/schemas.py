import re
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, field_validator

Category = Literal["secrets", "auth", "database", "config", "dependencies", "architecture"]
CategoryStatus = Literal["pass", "warn", "fail"]
Severity = Literal["critical", "high", "medium", "low"]
Verdict = Literal["production_ready", "fix_required", "rebuild_recommended"]

_OWNER_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$")
_REPO_RE = re.compile(r"^[a-zA-Z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[a-zA-Z0-9._/-]{1,100}$")


def validate_github_owner(value: str) -> str:
    """Validate and normalize a GitHub owner/organization name."""
    owner = value.strip()
    if not _OWNER_RE.match(owner):
        raise ValueError("Invalid GitHub owner name")
    return owner.lower()


def validate_github_repo(value: str) -> str:
    """Validate and normalize a GitHub repository name."""
    repo = value.strip()
    if not _REPO_RE.match(repo) or repo in {".", ".."}:
        raise ValueError("Invalid GitHub repository name")
    return repo.lower()


def validate_git_ref(value: str) -> str:
    """Validate branch, tag, or commit ref against safe Git refname rules."""
    ref = value.strip()
    if not _REF_RE.match(ref):
        raise ValueError("Invalid Git ref format")
    if (
        ref.startswith("/")
        or ref.endswith("/")
        or ref.startswith("-")
        or ref.endswith(".")
        or "//" in ref
        or ".." in ref
    ):
        raise ValueError("Invalid Git ref format")
    for segment in ref.split("/"):
        if not segment or segment == "." or segment.startswith(".") or segment.endswith(".lock"):
            raise ValueError("Invalid Git ref format")
    return ref


class ScanRequest(BaseModel):
    """Validated request payload for scanning a GitHub repository snapshot."""

    owner: str = Field(..., min_length=1, max_length=39)
    repo: str = Field(..., min_length=1, max_length=100)
    ref: str = Field(default="main", min_length=1, max_length=100)
    github_token: SecretStr | None = Field(default=None, repr=False)
    include_ai_remediation: bool = True

    @field_validator("owner")
    @classmethod
    def check_owner(cls, value: str) -> str:
        return validate_github_owner(value)

    @field_validator("repo")
    @classmethod
    def check_repo(cls, value: str) -> str:
        return validate_github_repo(value)

    @field_validator("ref")
    @classmethod
    def check_ref(cls, value: str) -> str:
        return validate_git_ref(value)


class FindingCreate(BaseModel):
    """Normalized security finding ready to persist in PostgreSQL."""

    rule_id: str = Field(..., min_length=1, max_length=64)
    category: Category
    severity: Severity
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1, max_length=4096)
    line_number: int | None = Field(default=None, ge=1)
    evidence_redacted: str | None = Field(default=None, max_length=1000)
    remediation: str = Field(..., min_length=1)


class CategoryScore(BaseModel):
    """Per-category risk breakdown for a security scan."""

    category: Category
    finding_count: int = Field(default=0, ge=0)
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)
    weighted_points: int = Field(default=0, ge=0)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: CategoryStatus = "pass"


class ScanResult(BaseModel):
    """Complete deterministic + AI-assisted scan outcome for a repository snapshot."""

    owner: str
    repo: str
    ref: str
    commit_sha: str | None = None
    files_scanned: int = Field(default=0, ge=0)
    risk_score: int = Field(default=0, ge=0, le=100)
    verdict: Verdict = "production_ready"
    summary: str = ""
    category_breakdown: list[CategoryScore] = Field(default_factory=list)
    verdict_rationale: list[str] = Field(default_factory=list)
    ai_remediation_applied: bool = False
    ai_summary: str | None = None
    findings: list[FindingCreate] = Field(default_factory=list)
