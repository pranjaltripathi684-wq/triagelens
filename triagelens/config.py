"""Configuration and logging utilities for TriageLens."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    """Application configuration loaded from environment variables with safe offline defaults."""

    db_path: Path
    rules_dir: Path
    attack_json_path: Path
    ollama_model: str
    ollama_host: str | None
    abuseipdb_api_key: str | None
    log_level: str

    @classmethod
    def from_env(cls) -> "Settings":
        """Build a Settings instance from environment variables."""
        default_db = PROJECT_ROOT / "data" / "triagelens.db"
        default_rules = PROJECT_ROOT / "rules"
        default_attack = PROJECT_ROOT / "data" / "enterprise-attack.json"

        return cls(
            db_path=Path(os.environ.get("TRIAGELENS_DB_PATH", str(default_db))),
            rules_dir=Path(os.environ.get("TRIAGELENS_RULES_DIR", str(default_rules))),
            attack_json_path=Path(
                os.environ.get("TRIAGELENS_ATTACK_JSON", str(default_attack))
            ),
            ollama_model=os.environ.get("TRIAGELENS_OLLAMA_MODEL", "qwen2.5:3b"),
            ollama_host=os.environ.get("TRIAGELENS_OLLAMA_HOST") or None,
            abuseipdb_api_key=os.environ.get("TRIAGELENS_ABUSEIPDB_API_KEY") or None,
            log_level=os.environ.get("TRIAGELENS_LOG_LEVEL", "INFO").upper(),
        )


def configure_logging(level: str | None = None) -> logging.Logger:
    """Configure root logging for TriageLens CLI and library components."""
    resolved_level = (level or os.environ.get("TRIAGELENS_LOG_LEVEL", "INFO")).upper()
    numeric_level = getattr(logging, resolved_level, logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        force=True,
    )
    return logging.getLogger("triagelens")
