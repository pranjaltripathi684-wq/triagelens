"""Smoke tests for Phase 0 configuration and CLI scaffold."""

from pathlib import Path

from triagelens.cli import build_parser
from triagelens.config import Settings, configure_logging


def test_settings_defaults_are_offline(monkeypatch) -> None:
    monkeypatch.delenv("TRIAGELENS_ABUSEIPDB_API_KEY", raising=False)
    settings = Settings.from_env()
    assert settings.abuseipdb_api_key is None
    assert settings.ollama_model == "qwen2.5:3b"
    assert settings.db_path.name == "triagelens.db"
    assert isinstance(settings.rules_dir, Path)


def test_logging_and_cli_parser_commands() -> None:
    logger = configure_logging("INFO")
    assert logger.name == "triagelens"
    parser = build_parser()
    args = parser.parse_args(["ingest", "sample.json"])
    assert args.command == "ingest"
    assert args.dataset == Path("sample.json")
