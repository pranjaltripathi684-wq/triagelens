"""Tests for Ollama incident summarisation, schema validation, and grounding."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from triagelens.cli import main as cli_main
from triagelens.correlate import persist_incidents
from triagelens.ingest import ingest_dataset, persist_alerts
from triagelens.schema import Alert, Event, Incident, OllamaSummaryPayload, ProcessNode
from triagelens.summarise import (
    _default_chat_fn,
    build_incident_facts,
    fetch_summaries,
    run_summarisation,
    summarise_incident,
)


def _sample_incident_and_events() -> tuple[Incident, dict[int, Event]]:
    ev1 = Event(
        id=10,
        timestamp=datetime(2020, 10, 19, 2, 56, 14, tzinfo=timezone.utc),
        host="WIN-01",
        event_id=1,
        channel="Microsoft-Windows-Sysmon/Operational",
        user="WIN-01\\alice",
        process_name="powershell.exe",
        process_guid="{p2}",
        parent_process_guid="{p1}",
        parent_process_name="cmd.exe",
        command_line="powershell.exe -enc SQBFAFgA",
        image_path="C:\\Windows\\System32\\powershell.exe",
        raw_json={"EventID": 1, "CommandLine": "powershell.exe -enc SQBFAFgA"},
        dataset_id="ds1",
    )
    unrelated_ev = Event(
        id=99,
        timestamp=datetime(2020, 10, 19, 2, 50, 0, tzinfo=timezone.utc),
        host="OTHER-HOST",
        event_id=1,
        channel="Microsoft-Windows-Sysmon/Operational",
        process_name="unrelated_calc.exe",
        command_line="unrelated_calc.exe",
        raw_json={"EventID": 1},
        dataset_id="ds1",
    )
    alert = Alert(
        alert_id="a1",
        dataset_id="ds1",
        rule_id="r1",
        rule_title="Suspicious Encoded PowerShell Command Line",
        severity="high",
        matched_event_ids=[10],
        matched_fields={"CommandLine": "powershell.exe -enc SQBFAFgA"},
        technique_ids=["T1059.001"],
        tactic_ids=["execution"],
        host="WIN-01",
        timestamp=datetime(2020, 10, 19, 2, 56, 14, tzinfo=timezone.utc),
        confidence=0.85,
    )
    inc = Incident(
        incident_id="INC-TEST01",
        host="WIN-01",
        start_time=datetime(2020, 10, 19, 2, 56, 14, tzinfo=timezone.utc),
        end_time=datetime(2020, 10, 19, 2, 56, 14, tzinfo=timezone.utc),
        alerts=[alert],
        techniques=[{"id": "T1059.001", "name": "PowerShell", "tactic": "execution"}],
        tactics=["execution"],
        process_tree=[
            ProcessNode(
                process_guid="{p1}",
                process_name="cmd.exe",
                children=[
                    ProcessNode(
                        process_guid="{p2}",
                        parent_process_guid="{p1}",
                        process_name="powershell.exe",
                        command_line="powershell.exe -enc SQBFAFgA",
                    )
                ],
            )
        ],
        severity="high",
    )
    return inc, {10: ev1, 99: unrelated_ev}


def test_build_incident_facts_excludes_unrelated_events() -> None:
    inc, ev_map = _sample_incident_and_events()
    facts = build_incident_facts(inc, ev_map)
    serialized = json.dumps(facts)
    assert "powershell.exe -enc SQBFAFgA" in serialized
    assert "unrelated_calc.exe" not in serialized


def test_summarise_verified_unverified_and_severity_floor() -> None:
    inc, ev_map = _sample_incident_and_events()

    verified_payload = OllamaSummaryPayload(
        title="Encoded PowerShell Execution on WIN-01",
        severity="low",  # Model tries to downgrade, floor must enforce 'high'
        attack_stage="execution",
        what_happened="cmd.exe spawned powershell.exe with an encoded command.",
        evidence=[
            "powershell.exe -enc SQBFAFgA",
            "cmd.exe -> powershell.exe",
            "T1059.001",
        ],
        next_steps=["Decode the base64 payload", "Isolate WIN-01 if unauthorized"],
        confidence="high",
    ).model_dump_json()

    summary_ok = summarise_incident(
        inc,
        events_by_id=ev_map,
        chat_fn=lambda **_: verified_payload,
    )
    assert summary_ok.grounding_status == "evidence_verified"
    assert summary_ok.severity == "high"
    assert "severity_floor_enforced" in summary_ok.verification_details

    hallucinated_payload = OllamaSummaryPayload(
        title="Fabricated Backdoor",
        severity="critical",
        attack_stage="command-and-control",
        what_happened="Attacker connected to fabricated IP.",
        evidence=[
            "powershell.exe -enc SQBFAFgA",
            "203.0.113.99",
        ],
        next_steps=["Block IP"],
        confidence="medium",
    ).model_dump_json()

    summary_bad = summarise_incident(
        inc,
        events_by_id=ev_map,
        chat_fn=lambda **_: hallucinated_payload,
    )
    assert summary_bad.grounding_status == "evidence_unverified"
    assert summary_bad.verification_details["unmatched_items"] == ["203.0.113.99"]
    assert summary_bad.severity == "critical"


def test_summarise_unavailable_graceful_fallback() -> None:
    inc, ev_map = _sample_incident_and_events()

    def _raise_conn(**_) -> str:
        raise ConnectionError("Ollama daemon is not running")

    summary = summarise_incident(inc, events_by_id=ev_map, chat_fn=_raise_conn)
    assert summary.grounding_status == "summary_unavailable"
    assert summary.severity == "high"
    assert "Summary unavailable" in summary.what_happened


def test_default_chat_fn_uses_temperature_zero_and_schema(monkeypatch) -> None:
    mock_chat = MagicMock(return_value={"message": {"content": "{}"}})
    monkeypatch.setattr("triagelens.summarise.ollama.chat", mock_chat)

    raw = _default_chat_fn(
        model="qwen2.5:3b",
        messages=[{"role": "user", "content": "hi"}],
        format_schema=OllamaSummaryPayload.model_json_schema(),
    )
    assert raw == "{}"
    mock_chat.assert_called_once()
    kwargs = mock_chat.call_args.kwargs
    assert kwargs["options"] == {"temperature": 0}
    assert kwargs["model"] == "qwen2.5:3b"
    assert "properties" in kwargs["format"]


def test_run_summarisation_persistence_and_cli(
    tmp_path: Path, tmp_db_path: Path, monkeypatch, capsys
) -> None:
    inc, ev_map = _sample_incident_and_events()
    ds = tmp_path / "ds1.json"
    ds.write_text(
        json.dumps(
            {
                "UtcTime": "2020-10-19 02:56:14.000",
                "Hostname": "WIN-01",
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgA",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ingest_dataset(ds, tmp_db_path, dataset_id="ds1")
    inc.alerts[0].matched_event_ids = [1]
    persist_alerts(tmp_db_path, inc.alerts, dataset_id="ds1")
    persist_incidents(tmp_db_path, [inc])

    # Mock ollama.chat to fail -> verifies CLI handles unavailable Ollama cleanly
    monkeypatch.setattr(
        "triagelens.summarise.ollama.chat",
        MagicMock(side_effect=ConnectionError("offline")),
    )
    rc = cli_main(["--db", str(tmp_db_path), "summarize"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "summary_unavailable" in out
    assert len(fetch_summaries(tmp_db_path)) == 1

    # Now mock valid grounded response via run_summarisation
    valid_json = OllamaSummaryPayload(
        title="Encoded PowerShell",
        severity="high",
        attack_stage="execution",
        what_happened="PowerShell ran encoded command.",
        evidence=["powershell.exe -enc SQBFAFgA"],
        next_steps=["Review command"],
        confidence="high",
    ).model_dump_json()
    summaries = run_summarisation(
        tmp_db_path,
        model_name="qwen2.5:3b",
        chat_fn=lambda **_: valid_json,
    )
    assert summaries[0].grounding_status == "evidence_verified"
    assert fetch_summaries(tmp_db_path)["INC-TEST01"].grounding_status == "evidence_verified"
