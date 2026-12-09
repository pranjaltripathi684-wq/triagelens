"""Tests for ATT&CK lookup, process-tree reconstruction, IP classification, and correlation."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from triagelens.cli import main as cli_main
from triagelens.correlate import (
    calculate_incident_severity,
    correlate_alerts,
    fetch_incidents,
    order_tactics,
    run_triage,
    update_analyst_decision,
)
from triagelens.enrich import (
    build_process_tree,
    classify_ip,
    enrich_techniques,
    format_process_chains,
    load_attack_lookup,
    lookup_abuseipdb,
)
from triagelens.ingest import ingest_dataset, persist_alerts
from triagelens.schema import Alert, Event


def _eid1(
    eid_num: int,
    guid: str,
    parent_guid: str,
    image: str,
    minute: int,
    host: str = "WIN-01",
    cmd: str = "",
) -> Event:
    return Event(
        id=eid_num,
        timestamp=datetime(2020, 10, 19, 2, minute, 0, tzinfo=timezone.utc),
        host=host,
        event_id=1,
        channel="Microsoft-Windows-Sysmon/Operational",
        process_name=image.split("\\")[-1],
        process_guid=guid,
        parent_process_guid=parent_guid,
        command_line=cmd or image,
        image_path=image,
        raw_json={"EventID": 1, "Image": image},
        dataset_id="ds1",
    )


def _alert(
    aid: str,
    host: str,
    minute: int,
    *,
    severity: str = "medium",
    rule_id: str = "r1",
    techniques: list[str] | None = None,
    tactics: list[str] | None = None,
    event_ids: list[int] | None = None,
) -> Alert:
    return Alert(
        alert_id=aid,
        dataset_id="ds1",
        rule_id=rule_id,
        rule_title=f"Rule {rule_id}",
        severity=severity,  # type: ignore[arg-type]
        matched_event_ids=event_ids or [1],
        matched_fields={},
        technique_ids=techniques or ["T1059.001"],
        tactic_ids=tactics or ["execution"],
        host=host,
        timestamp=datetime(2020, 10, 19, 2, minute, 0, tzinfo=timezone.utc),
        confidence=0.85,
    )


def test_attack_lookup_and_missing_fallback(tmp_path: Path) -> None:
    assert load_attack_lookup(tmp_path / "missing.json") == {}

    stix_path = tmp_path / "attack.json"
    stix_path.write_text(
        json.dumps(
            {
                "type": "bundle",
                "objects": [
                    {
                        "type": "attack-pattern",
                        "name": "PowerShell",
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": "T1059.001"}
                        ],
                        "kill_chain_phases": [
                            {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                        ],
                    },
                    {
                        "type": "attack-pattern",
                        "name": "LSASS Memory",
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": "T1003.001"}
                        ],
                        "kill_chain_phases": [
                            {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
                        ],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    lookup = load_attack_lookup(stix_path)
    assert lookup["T1059.001"]["name"] == "PowerShell"
    enriched = enrich_techniques(["T1059.001", "T9999"], lookup)
    assert enriched[0] == {"id": "T1059.001", "name": "PowerShell", "tactic": "execution"}
    assert enriched[1] == {"id": "T9999", "name": "T9999", "tactic": "unknown"}


def test_process_tree_reconstruction_chain() -> None:
    events = [
        _eid1(1, "{g1}", "{root}", "C:\\Program Files\\Microsoft Office\\winword.exe", 1),
        _eid1(2, "{g2}", "{g1}", "C:\\Windows\\System32\\cmd.exe", 2),
        _eid1(3, "{g3}", "{g2}", "C:\\Windows\\System32\\powershell.exe", 3),
        _eid1(4, "{g4}", "{orphan}", "C:\\Windows\\System32\\whoami.exe", 4),
    ]
    roots = build_process_tree(events)
    chains = format_process_chains(roots)
    assert "winword.exe -> cmd.exe -> powershell.exe" in chains
    assert "whoami.exe" in chains


def test_ip_classification_and_offline_abuseipdb_default() -> None:
    assert classify_ip("127.0.0.1") == "loopback"
    assert classify_ip("::1") == "loopback"
    assert classify_ip("10.0.0.5") == "private"
    assert classify_ip("192.168.1.25") == "private"
    assert classify_ip("fe80::1") == "private"
    assert classify_ip("8.8.8.8") == "external"
    assert classify_ip("not-an-ip") == "invalid"
    assert lookup_abuseipdb("8.8.8.8", api_key=None) is None
    assert lookup_abuseipdb("8.8.8.8", api_key="dummy-key", enable_external=False) is None


def test_correlation_15_min_window_kill_chain_and_severity() -> None:
    tactics = order_tactics(["credential-access", "execution", "persistence"])
    assert tactics == ["execution", "persistence", "credential-access"]

    # 3 alerts on WIN-01: two within 10 mins, third 25 mins later; plus 1 on WIN-02
    a1 = _alert("a1", "WIN-01", 0, severity="low", rule_id="r1", techniques=["T1053.005"], tactics=["execution", "persistence"], event_ids=[1])
    a2 = _alert("a2", "WIN-01", 10, severity="medium", rule_id="r2", techniques=["T1003.001"], tactics=["credential-access"], event_ids=[3])
    a3 = _alert("a3", "WIN-01", 35, severity="low", rule_id="r3", techniques=["T1033"], tactics=["discovery"], event_ids=[4])
    a4 = _alert("a4", "WIN-02", 5, severity="high", rule_id="r4", techniques=["T1059.001"], tactics=["execution"], event_ids=[5])

    events = [
        _eid1(1, "{g1}", "{root}", "C:\\Windows\\winword.exe", 0, host="WIN-01"),
        _eid1(2, "{g2}", "{g1}", "C:\\Windows\\cmd.exe", 1, host="WIN-01"),
        _eid1(3, "{g3}", "{g2}", "C:\\Windows\\powershell.exe", 10, host="WIN-01"),
        _eid1(4, "{g4}", "{other}", "C:\\Windows\\whoami.exe", 35, host="WIN-01"),
        _eid1(5, "{g5}", "{other2}", "C:\\Windows\\powershell.exe", 5, host="WIN-02"),
    ]
    incidents = correlate_alerts([a1, a2, a3, a4], events)
    assert len(incidents) == 3

    # Cluster (a1, a2) has 3 tactics + credential-access -> medium +1 (tactics>=3) +1 (cred) = critical!
    top = incidents[0]
    assert top.host == "WIN-01"
    assert len(top.alerts) == 2
    assert top.severity == "critical"
    assert top.tactics == ["execution", "persistence", "credential-access"]
    assert "winword.exe -> cmd.exe -> powershell.exe" in format_process_chains(top.process_tree)


def test_triage_persistence_analyst_decision_and_cli(
    tmp_path: Path, tmp_db_path: Path, capsys
) -> None:
    ds = tmp_path / "events.json"
    ds.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "UtcTime": "2020-10-19 02:56:14.000",
                        "Hostname": "WIN-01",
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "Image": "C:\\Windows\\System32\\cmd.exe",
                        "ProcessGuid": "{p1}",
                        "ParentProcessGuid": "{root}",
                    }
                ),
                json.dumps(
                    {
                        "UtcTime": "2020-10-19 02:56:15.000",
                        "Hostname": "WIN-01",
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "Image": "C:\\Windows\\System32\\powershell.exe",
                        "ProcessGuid": "{p2}",
                        "ParentProcessGuid": "{p1}",
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    ingest_dataset(ds, tmp_db_path, dataset_id="ds1")
    alerts = [
        _alert("a1", "WIN-01", 56, severity="high", rule_id="r1", event_ids=[1]),
        _alert("a2", "WIN-01", 57, severity="medium", rule_id="r2", event_ids=[2]),
    ]
    persist_alerts(tmp_db_path, alerts, dataset_id="ds1")

    rc = cli_main(["--db", str(tmp_db_path), "triage", "--dataset-id", "ds1"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Correlated into 1 incident(s)." in out
    assert "cmd.exe -> powershell.exe" in out

    loaded = fetch_incidents(tmp_db_path)
    assert len(loaded) == 1
    assert loaded[0].status == "open"
    update_analyst_decision(tmp_db_path, loaded[0].incident_id, "true_positive")
    updated = fetch_incidents(tmp_db_path)
    assert updated[0].status == "triaged"
    assert updated[0].analyst_decision == "true_positive"
