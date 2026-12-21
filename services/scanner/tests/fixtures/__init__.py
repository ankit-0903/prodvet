"""Declarative fixture repository builders for scanner end-to-end tests."""

from tests.fixtures.clean_repo import build_clean_repo
from tests.fixtures.vulnerable_repo import build_vulnerable_repo

__all__ = ["build_clean_repo", "build_vulnerable_repo"]
