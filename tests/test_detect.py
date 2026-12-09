"""Integration tests for the curated Sigma ruleset and `triagelens detect` pipeline."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from triagelens.cli import main as cli_main
from triagelens.config import PROJECT_ROOT
from triagelens.ingest import fetch_alerts, ingest_dataset
from triagelens.sigma import load_sigma_rules, run_detection


def test_curated_rules_directory_loads_cleanly(caplog) -> None:
    rules_dir = PROJECT_ROOT / "rules"
    with caplog.at_level(logging.WARNING):
        rules = load_sigma_rules(rules_dir)

    assert len(rules) >= 15
    assert "[SKIPPED RULE]" not in caplog.text

    all_techniques = {t for rule in rules for t in rule.technique_ids}
    for expected in ("T1059.001", "T1003.001", "T1053.005", "T1547.001", "T1105", "T1047", "T1490"):
        assert expected in all_techniques


def test_detect_pipeline_persists_alerts_and_cli_prints_table(
    tmp_path: Path, tmp_db_path: Path, capsys
) -> None:
    events = [
        {
            "UtcTime": "2020-10-19 02:56:14.283",
            "Hostname": "WIN-WORKSTATION",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "User": "WIN-WORKSTATION\\alice",
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "schtasks.exe /Create /TN Updater /TR calc.exe /SC ONLOGON",
        },
        {
            "UtcTime": "2020-10-19 02:56:19.000",
            "Hostname": "WIN-WORKSTATION",
            "Channel": "Security",
            "EventID": 1102,
            "SourceName": "Microsoft-Windows-Eventlog",
        },
    ]
    ds = tmp_path / "attack.json"
    ds.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    ingested, _ = ingest_dataset(ds, tmp_db_path, dataset_id="attack")
    assert ingested == 2

    rules_dir = PROJECT_ROOT / "rules"
    rules, alerts = run_detection(tmp_db_path, rules_dir, dataset_id="attack")
    assert len(rules) >= 15
    assert len(alerts) >= 2

    stored = fetch_alerts(tmp_db_path, dataset_id="attack")
    assert len(stored) == len(alerts)
    titles = {a.rule_title for a in stored}
    assert "Scheduled Task Creation Via Schtasks.EXE" in titles
    assert "Security Eventlog Cleared" in titles

    rc = cli_main(
        ["--db", str(tmp_db_path), "detect", "--dataset-id", "attack", "--rules-dir", str(rules_dir)]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "SEVERITY" in out
    assert "TECHNIQUE" in out
    assert "WIN-WORKSTATION" in out
    assert "Scheduled Task Creation Via Schtasks.EXE" in out
