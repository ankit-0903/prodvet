"""Deterministic security analyzers for repository source files."""

from app.analyzers.secrets import scan_secrets

__all__ = ["scan_secrets"]
