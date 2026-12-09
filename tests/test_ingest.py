"""Tests for OTRF log ingestion, normalisation, and SQLite persistence."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

from triagelens.cli import main as cli_main
from triagelens.ingest import (
    fetch_events,
    get_connection,
    ingest_dataset,
    list_process_creation_events,
    normalise_otrf_record,
)


def test_normalise_sysmon_and_security_events() -> None:
    eid1 = {
        "UtcTime": "2020-10-19 02:56:14.283",
        "Hostname": "WORKSTATION5",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "User": "WORKSTATION5\\wardog",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "ProcessGuid": "{1111}",
        "ParentProcessGuid": "{0000}",
        "CommandLine": "cmd.exe /c whoami",
    }
    ev1 = normalise_otrf_record(eid1, "ds1")
    assert ev1.event_id == 1
    assert ev1.process_name == "cmd.exe"
    assert ev1.parent_process_name == "explorer.exe"
    assert ev1.command_line == "cmd.exe /c whoami"
    assert ev1.raw_json["CommandLine"] == "cmd.exe /c whoami"

    eid3 = {
        "@timestamp": "2020-09-21T21:58:46.472Z",
        "Hostname": "WORKSTATION5.theshire.local",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 3,
        "Image": "C:\\Windows\\System32\\svchost.exe",
        "DestinationIp": "40.70.224.145",
        "DestinationPort": "443",
    }
    ev3 = normalise_otrf_record(eid3, "ds1")
    assert ev3.event_id == 3
    assert ev3.destination_ip == "40.70.224.145"
    assert ev3.destination_port == 443

    eid10 = {
        "UtcTime": "2020-10-19 02:56:18.954",
        "Hostname": "WORKSTATION5",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 10,
        "SourceImage": "C:\\Users\\wardog\\dumpert.exe",
        "SourceProcessGUID": "{2222}",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1010",
    }
    ev10 = normalise_otrf_record(eid10, "ds1")
    assert ev10.process_name == "dumpert.exe"
    assert ev10.process_guid == "{2222}"
    assert ev10.raw_json["TargetImage"].endswith("lsass.exe")

    eid11 = {
        "UtcTime": "2020-10-20 02:46:45.192",
        "Hostname": "WORKSTATION5",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 11,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "TargetFilename": "C:\\Users\\wardog\\AppData\\Local\\Temp\\art.bat",
    }
    ev11 = normalise_otrf_record(eid11, "ds1")
    assert ev11.file_path == "C:\\Users\\wardog\\AppData\\Local\\Temp\\art.bat"

    eid13 = {
        "UtcTime": "2020-10-20 02:46:43.052",
        "Hostname": "WORKSTATION5",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 13,
        "Image": "C:\\Windows\\System32\\reg.exe",
        "TargetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    }
    ev13 = normalise_otrf_record(eid13, "ds1")
    assert ev13.registry_path and ev13.registry_path.endswith("Updater")

    eid1102 = {
        "TimeCreated": "2020-10-18 10:56:05.751",
        "Hostname": "WORKSTATION5",
        "Channel": "Security",
        "EventID": 1102,
        "SubjectUserName": "Administrator",
        "SubjectDomainName": "WORKSTATION5",
    }
    ev1102 = normalise_otrf_record(eid1102, "ds1")
    assert ev1102.event_id == 1102
    assert ev1102.channel == "Security"
    assert ev1102.user == "WORKSTATION5\\Administrator"


def test_ingest_ndjson_json_array_and_zip(tmp_path: Path, tmp_db_path: Path) -> None:
    records = [
        {
            "UtcTime": "2020-10-19 02:56:14.283",
            "Hostname": "WIN-01",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "ProcessGuid": "{aaaa}",
            "ParentProcessGuid": "{0000}",
            "CommandLine": "powershell.exe -enc AAAA",
        },
        {
            "UtcTime": "2020-10-19 02:56:16.000",
            "Hostname": "WIN-01",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 3,
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "DestinationIp": "10.0.0.5",
            "DestinationPort": 443,
        },
        {"bad_record": "missing timestamp and event id"},
    ]

    ndjson_file = tmp_path / "sample.json"
    ndjson_file.write_text(
        "\n".join(json.dumps(r) for r in records),
        encoding="utf-8",
    )

    ingested, skipped = ingest_dataset(ndjson_file, tmp_db_path, dataset_id="ndjson-ds")
    assert ingested == 2
    assert skipped == 1

    proc_events = list_process_creation_events(tmp_db_path, dataset_id="ndjson-ds")
    assert len(proc_events) == 1
    assert proc_events[0].process_name == "powershell.exe"
    assert proc_events[0].raw_json["CommandLine"] == "powershell.exe -enc AAAA"

    # Verify indexes exist
    with get_connection(tmp_db_path) as conn:
        idx_rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
        ).fetchall()
        idx_names = {r["name"] for r in idx_rows}
        assert "idx_events_host_time" in idx_names
        assert "idx_events_time" in idx_names

    # Verify JSON array & zip support
    array_file = tmp_path / "array.json"
    array_file.write_text(json.dumps(records[:2]), encoding="utf-8")
    zip_file = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        zf.write(array_file, arcname="inner.json")

    ingested_zip, skipped_zip = ingest_dataset(zip_file, tmp_db_path, dataset_id="zip-ds")
    assert ingested_zip == 2
    assert skipped_zip == 0
    assert len(fetch_events(tmp_db_path, dataset_id="zip-ds")) == 2


def test_cli_ingest_success_and_missing_file(
    tmp_path: Path, tmp_db_path: Path, capsys
) -> None:
    ds = tmp_path / "mini.json"
    ds.write_text(
        json.dumps(
            {
                "UtcTime": "2020-10-19 02:56:14.283",
                "Hostname": "WIN-02",
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\whoami.exe",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rc = cli_main(["--db", str(tmp_db_path), "ingest", str(ds)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Ingested 1 events" in out
    assert "Process creation events (EID 1): 1" in out

    rc_missing = cli_main(["--db", str(tmp_db_path), "ingest", str(tmp_path / "nope.json")])
    assert rc_missing == 1
