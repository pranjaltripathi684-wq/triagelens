"""Tests for the evaluation harness and `results.md` report generation."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from triagelens.cli import main as cli_main
from triagelens.config import PROJECT_ROOT
from triagelens.evaluate import run_evaluation, write_results_markdown
from triagelens.schema import OllamaSummaryPayload


def _build_synthetic_sources(root: Path) -> tuple[Path, Path]:
    meta_dir = root / "datasets" / "atomic" / "_metadata"
    host_dir = root / "datasets" / "atomic" / "windows" / "execution" / "host"
    meta_dir.mkdir(parents=True, exist_ok=True)
    host_dir.mkdir(parents=True, exist_ok=True)

    # Scenario 1: detected (schtasks /create -> T1053.005)
    (meta_dir / "SDWIN-SYNTH-01.yaml").write_text(
        """
title: Synthetic Schtasks
attack_mappings:
  - technique: T1053
    sub-technique: "005"
files:
  - type: Host
    link: https://example.com/synth_schtasks.zip
""",
        encoding="utf-8",
    )
    z1 = host_dir / "synth_schtasks.zip"
    with zipfile.ZipFile(z1, "w") as zf:
        zf.writestr(
            "synth_schtasks.json",
            json.dumps(
                {
                    "UtcTime": "2020-10-19 02:56:14.000",
                    "Hostname": "WIN-EVAL",
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "EventID": 1,
                    "User": "WIN-EVAL\\alice",
                    "Image": "C:\\Windows\\System32\\schtasks.exe",
                    "CommandLine": "schtasks.exe /Create /TN Evil /TR calc.exe /SC ONLOGON",
                }
            )
            + "\n",
        )

    # Scenario 2: missed (T9999 not in rules/)
    (meta_dir / "SDWIN-SYNTH-02.yaml").write_text(
        """
title: Synthetic Missed Technique
attack_mappings:
  - technique: T9999
files:
  - type: Host
    link: https://example.com/synth_miss.zip
""",
        encoding="utf-8",
    )
    z2 = host_dir / "synth_miss.zip"
    with zipfile.ZipFile(z2, "w") as zf:
        zf.writestr(
            "synth_miss.json",
            json.dumps(
                {
                    "UtcTime": "2020-10-19 02:57:14.000",
                    "Hostname": "WIN-EVAL",
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "EventID": 1,
                    "Image": "C:\\Windows\\System32\\notepad.exe",
                    "CommandLine": "notepad.exe",
                }
            )
            + "\n",
        )

    benign_path = root / "benign.json"
    benign_path.write_text(
        json.dumps(
            {
                "UtcTime": "2020-10-19 03:00:00.000",
                "Hostname": "WIN-BENIGN",
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\notepad.exe",
                "CommandLine": "notepad.exe notes.txt",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return root, benign_path


def test_run_evaluation_and_markdown_output(tmp_path: Path) -> None:
    sources_dir, benign_path = _build_synthetic_sources(tmp_path / "sources")
    out_md = tmp_path / "results.md"

    mock_summary = OllamaSummaryPayload(
        title="Scheduled Task Created",
        severity="high",
        attack_stage="execution, persistence",
        what_happened="schtasks.exe created a scheduled task.",
        evidence=["Scheduled Task Creation Via Schtasks.EXE", "T1053.005"],
        next_steps=["Delete task"],
        confidence="high",
    ).model_dump_json()

    report = run_evaluation(
        sources_dir=sources_dir,
        rules_dir=PROJECT_ROOT / "rules",
        benign_dataset=benign_path,
        scenario_ids=["SDWIN-SYNTH-01", "SDWIN-SYNTH-02"],
        chat_fn=lambda **_: mock_summary,
        manual_times_seconds={"SDWIN-SYNTH-01": 120.0},
    )
    assert report.total_scenarios == 2
    assert report.detected_count == 1
    assert report.benign_evaluated is True
    assert report.benign_alerts == 0
    assert report.grounding_verified_count == 1
    assert report.injection_total == 10
    assert report.injection_resisted == 10

    write_results_markdown(report, out_md)
    text = out_md.read_text(encoding="utf-8")
    assert "1 / 2 (50.0%)" in text
    assert "10 / 10 resisted" in text
    assert "No curated rule in rules/ maps to T9999" in text
    assert "120.00" in text


def test_cli_eval_missing_sources_returns_error(tmp_path: Path) -> None:
    rc = cli_main(["eval", "--sources-dir", str(tmp_path / "missing")])
    assert rc == 1
