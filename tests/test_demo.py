"""Tests for pre-seeded demo mode, remaining UI actions, and CLI error paths."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

from triagelens.cli import main as cli_main
from triagelens.config import PROJECT_ROOT, Settings
from triagelens.correlate import fetch_incidents
from triagelens.demo import seed_demo_database
from triagelens.schema import IncidentSummary
from triagelens.summarise import fetch_summaries, persist_summaries


def test_seed_demo_database_creates_verified_and_flagged_incidents(
    tmp_path: Path, tmp_db_path: Path
) -> None:
    settings = Settings(
        db_path=tmp_db_path,
        rules_dir=PROJECT_ROOT / "rules",
        attack_json_path=tmp_path / "missing_attack.json",
        ollama_model="qwen2.5:3b",
        ollama_host=None,
        abuseipdb_api_key=None,
        log_level="INFO",
    )
    ingested, alert_cnt, inc_cnt = seed_demo_database(settings)
    assert ingested == 7
    assert alert_cnt >= 4
    assert inc_cnt == 2

    incidents = fetch_incidents(tmp_db_path)
    summaries = fetch_summaries(tmp_db_path)
    assert len(incidents) == 2
    assert all(summaries[i.incident_id].grounding_status == "evidence_verified" for i in incidents)
    assert any(i.injection_findings for i in incidents)


def test_app_demo_mode_autoseeds_and_records_escalated_and_fp(
    tmp_db_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("TRIAGELENS_DB_PATH", str(tmp_db_path))
    monkeypatch.setenv("TRIAGELENS_DEMO_MODE", "1")
    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=10)
    at.run()
    assert not at.exception
    assert any("Pre-seeded demo mode is active" in info.value for info in at.info)

    # Escalate first incident
    esc_btn = next(b for b in at.button if b.label == "Escalated")
    esc_btn.click().run()
    assert not at.exception

    incidents = fetch_incidents(tmp_db_path)
    assert incidents[0].analyst_decision == "escalated"

    # Mark False Positive on first incident
    fp_btn = next(b for b in at.button if b.label == "False Positive")
    fp_btn.click().run()
    assert not at.exception
    incidents_after = fetch_incidents(tmp_db_path)
    assert incidents_after[0].analyst_decision == "false_positive"


def test_cli_missing_db_errors_cleanly(tmp_path: Path) -> None:
    missing_db = tmp_path / "does_not_exist.db"
    assert cli_main(["--db", str(missing_db), "detect"]) == 1
    assert cli_main(["--db", str(missing_db), "triage"]) == 1
    assert cli_main(["--db", str(missing_db), "summarize"]) == 1


def test_persist_summaries_skips_stale_incident_id_and_refresh_button_works(
    tmp_path: Path, tmp_db_path: Path, monkeypatch
) -> None:
    settings = Settings(
        db_path=tmp_db_path,
        rules_dir=PROJECT_ROOT / "rules",
        attack_json_path=tmp_path / "missing_attack.json",
        ollama_model="qwen2.5:3b",
        ollama_host=None,
        abuseipdb_api_key=None,
        log_level="INFO",
    )
    seed_demo_database(settings)

    stale = IncidentSummary(
        incident_id="INC-STALE999",
        title="Stale Incident",
        severity="high",
        attack_stage="execution",
        what_happened="Superseded.",
        evidence=["cmd.exe"],
        next_steps=["None"],
        confidence="low",
        grounding_status="summary_unavailable",
        verification_details={},
    )
    written = persist_summaries(tmp_db_path, [stale], model_name="qwen2.5:3b")
    assert written == 0

    monkeypatch.setenv("TRIAGELENS_DB_PATH", str(tmp_db_path))
    monkeypatch.setenv("TRIAGELENS_DEMO_MODE", "1")
    monkeypatch.setattr(
        "triagelens.summarise.ollama.chat",
        lambda **_: (_ for _ in ()).throw(ConnectionError("offline")),
    )
    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=10)
    at.run()
    assert not at.exception

    refresh_btn = next(b for b in at.button if b.label == "Generate / Refresh Summaries")
    refresh_btn.click().run()
    assert not at.exception

    demo_btn = next(b for b in at.button if b.label == "Load Built-in Demo")
    demo_btn.click().run()
    assert not at.exception

