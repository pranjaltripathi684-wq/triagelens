"""Shared pytest fixtures and helpers for TriageLens."""

from __future__ import annotations

from pathlib import Path
import pytest


@pytest.fixture()
def tmp_db_path(tmp_path: Path) -> Path:
    """Return an isolated SQLite database path inside pytest's temporary directory."""
    return tmp_path / "test_triagelens.db"
