"""Log ingestion, normalisation, and SQLite persistence for TriageLens."""

from __future__ import annotations

import json
import logging
import ntpath
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from triagelens.schema import Alert, Event, InjectionFinding

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    channel TEXT NOT NULL DEFAULT '',
    user TEXT,
    process_name TEXT,
    process_guid TEXT,
    parent_process_guid TEXT,
    parent_process_name TEXT,
    command_line TEXT,
    image_path TEXT,
    destination_ip TEXT,
    destination_port INTEGER,
    file_path TEXT,
    registry_path TEXT,
    raw_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_host_time ON events(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_eid ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_dataset ON events(dataset_id);
CREATE INDEX IF NOT EXISTS idx_events_pguid ON events(process_guid);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_title TEXT NOT NULL,
    severity TEXT NOT NULL,
    matched_event_ids TEXT NOT NULL,
    matched_fields TEXT NOT NULL,
    technique_ids TEXT NOT NULL,
    tactic_ids TEXT NOT NULL,
    host TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    confidence REAL NOT NULL,
    injection_findings TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_alerts_host_time ON alerts(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    techniques TEXT NOT NULL,
    tactics TEXT NOT NULL,
    process_tree TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    analyst_decision TEXT,
    decision_updated_at TEXT,
    injection_findings TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_host_time ON incidents(host, start_time);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS incident_summaries (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    attack_stage TEXT NOT NULL,
    what_happened TEXT NOT NULL,
    evidence TEXT NOT NULL,
    next_steps TEXT NOT NULL,
    confidence TEXT NOT NULL,
    grounding_status TEXT NOT NULL,
    verification_details TEXT NOT NULL,
    model_name TEXT,
    created_at TEXT NOT NULL
);
"""


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection and ensure the TriageLens schema exists."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    return conn


def init_db(db_path: Path) -> None:
    """Initialise the SQLite database tables and indexes."""
    with get_connection(db_path) as conn:
        conn.commit()


def _parse_timestamp(raw: dict[str, Any]) -> datetime:
    """Parse OTRF / Windows log timestamp fields into a UTC-aware datetime."""
    candidates = (
        raw.get("UtcTime"),
        raw.get("@timestamp"),
        raw.get("TimeCreated"),
        raw.get("EventTime"),
        raw.get("CreationUtcTime"),
        raw.get("EventReceivedTime"),
    )
    for value in candidates:
        if not value or not isinstance(value, str):
            continue
        text = value.strip()
        if not text:
            continue
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    dt = None  # type: ignore[assignment]
            if dt is None:
                continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt

    raise ValueError(
        "Unable to parse event timestamp from UtcTime, @timestamp, TimeCreated, or EventTime"
    )


def _basename(path_value: str | None) -> str | None:
    """Extract Windows filename from an image or process path."""
    if not path_value:
        return None
    cleaned = path_value.strip()
    if not cleaned:
        return None
    return ntpath.basename(cleaned)


def _coerce_int(value: Any) -> int | None:
    """Safely coerce an integer-like value to int, returning None when invalid."""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_user(raw: dict[str, Any]) -> str | None:
    """Extract user identity from Sysmon or Windows Security event fields."""
    if raw.get("User"):
        return str(raw["User"])
    subject_user = raw.get("SubjectUserName")
    if subject_user:
        domain = raw.get("SubjectDomainName")
        return f"{domain}\\{subject_user}" if domain else str(subject_user)
    target_user = raw.get("TargetUserName")
    if target_user:
        domain = raw.get("TargetDomainName")
        return f"{domain}\\{target_user}" if domain else str(target_user)
    if raw.get("AccountName"):
        return str(raw["AccountName"])
    return None


def normalise_otrf_record(raw: dict[str, Any], dataset_id: str) -> Event:
    """Normalise a single OTRF JSON log record into an Event model."""
    timestamp = _parse_timestamp(raw)

    host_raw = raw.get("Hostname") or raw.get("Computer") or raw.get("host") or "unknown"
    host = str(host_raw).strip() or "unknown"

    event_id = _coerce_int(raw.get("EventID"))
    if event_id is None:
        raise ValueError("Missing or non-integer EventID in log record")

    channel = str(raw.get("Channel") or raw.get("SourceName") or "").strip()

    image_path = raw.get("Image") or raw.get("SourceImage") or raw.get("NewProcessName")
    if image_path is not None:
        image_path = str(image_path)

    process_name = (
        str(raw["ProcessName"])
        if raw.get("ProcessName")
        else _basename(image_path)
    )

    process_guid = raw.get("ProcessGuid") or raw.get("SourceProcessGUID")
    if process_guid is not None:
        process_guid = str(process_guid)

    parent_process_guid = raw.get("ParentProcessGuid")
    if parent_process_guid is not None:
        parent_process_guid = str(parent_process_guid)

    parent_image = raw.get("ParentImage") or raw.get("ParentProcessName")
    parent_process_name = _basename(str(parent_image)) if parent_image else None

    command_line = raw.get("CommandLine")
    if command_line is not None:
        command_line = str(command_line)

    destination_ip = raw.get("DestinationIp")
    if destination_ip is not None:
        destination_ip = str(destination_ip)

    destination_port = _coerce_int(raw.get("DestinationPort"))

    file_path = raw.get("TargetFilename")
    if file_path is not None:
        file_path = str(file_path)

    registry_path = raw.get("TargetObject")
    if registry_path is not None:
        registry_path = str(registry_path)

    return Event(
        timestamp=timestamp,
        host=host,
        event_id=event_id,
        channel=channel,
        user=_extract_user(raw),
        process_name=process_name,
        process_guid=process_guid,
        parent_process_guid=parent_process_guid,
        parent_process_name=parent_process_name,
        command_line=command_line,
        image_path=image_path,
        destination_ip=destination_ip,
        destination_port=destination_port,
        file_path=file_path,
        registry_path=registry_path,
        raw_json=raw,
        dataset_id=dataset_id,
    )


def _iter_json_lines(text_stream: Iterator[str]) -> Iterator[dict[str, Any]]:
    """Yield JSON dict records from either NDJSON lines or a JSON array document."""
    buffered_lines: list[str] = []
    first_non_empty: str | None = None

    for raw_line in text_stream:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if first_non_empty is None:
            first_non_empty = stripped
            if stripped.startswith("["):
                buffered_lines.append(stripped)
                continue
        if buffered_lines:
            buffered_lines.append(stripped)
            continue

        obj = json.loads(stripped)
        if isinstance(obj, dict):
            yield obj

    if buffered_lines:
        parsed = json.loads("\n".join(buffered_lines))
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    yield item


def load_otrf_records(dataset_path: Path) -> Iterator[dict[str, Any]]:
    """Read raw JSON records from an OTRF .json/.ndjson file or a .zip containing JSON."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    if dataset_path.suffix.lower() == ".zip":
        with zipfile.ZipFile(dataset_path, "r") as zf:
            json_members = [m for m in zf.namelist() if m.lower().endswith(".json")]
            if not json_members:
                raise ValueError(f"No .json files found inside archive: {dataset_path}")
            for member in json_members:
                with zf.open(member, "r") as handle:
                    lines = (
                        line.decode("utf-8", errors="replace")
                        for line in handle
                    )
                    yield from _iter_json_lines(lines)
        return

    with dataset_path.open("r", encoding="utf-8", errors="replace") as handle:
        yield from _iter_json_lines(handle)


def ingest_dataset(
    dataset_path: Path,
    db_path: Path,
    dataset_id: str | None = None,
    replace_existing: bool = False,
) -> tuple[int, int]:
    """Ingest an OTRF dataset into SQLite and return (ingested_count, skipped_count)."""
    resolved_dataset_id = dataset_id or dataset_path.stem
    ingested = 0
    skipped = 0
    batch: list[tuple[Any, ...]] = []

    with get_connection(db_path) as conn:
        if replace_existing:
            conn.execute("DELETE FROM events WHERE dataset_id = ?", (resolved_dataset_id,))

        for idx, raw in enumerate(load_otrf_records(dataset_path), start=1):
            try:
                event = normalise_otrf_record(raw, dataset_id=resolved_dataset_id)
            except Exception as exc:
                skipped += 1
                logger.warning("Skipping record %d in %s: %s", idx, dataset_path.name, exc)
                continue

            batch.append(
                (
                    event.dataset_id,
                    event.timestamp.isoformat(),
                    event.host,
                    event.event_id,
                    event.channel,
                    event.user,
                    event.process_name,
                    event.process_guid,
                    event.parent_process_guid,
                    event.parent_process_name,
                    event.command_line,
                    event.image_path,
                    event.destination_ip,
                    event.destination_port,
                    event.file_path,
                    event.registry_path,
                    json.dumps(event.raw_json, ensure_ascii=False),
                )
            )
            ingested += 1

            if len(batch) >= 2000:
                _insert_event_batch(conn, batch)
                batch.clear()

        if batch:
            _insert_event_batch(conn, batch)
        conn.commit()

    logger.info(
        "Ingested %d events from %s (skipped %d) into %s",
        ingested,
        dataset_path.name,
        skipped,
        db_path,
    )
    return ingested, skipped


def _insert_event_batch(conn: sqlite3.Connection, rows: list[tuple[Any, ...]]) -> None:
    """Insert a batch of normalised event tuples into SQLite."""
    conn.executemany(
        """
        INSERT INTO events (
            dataset_id, timestamp, host, event_id, channel, user,
            process_name, process_guid, parent_process_guid, parent_process_name,
            command_line, image_path, destination_ip, destination_port,
            file_path, registry_path, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def row_to_event(row: sqlite3.Row) -> Event:
    """Convert a SQLite events row back into an Event model."""
    return Event(
        id=row["id"],
        dataset_id=row["dataset_id"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        host=row["host"],
        event_id=row["event_id"],
        channel=row["channel"],
        user=row["user"],
        process_name=row["process_name"],
        process_guid=row["process_guid"],
        parent_process_guid=row["parent_process_guid"],
        parent_process_name=row["parent_process_name"],
        command_line=row["command_line"],
        image_path=row["image_path"],
        destination_ip=row["destination_ip"],
        destination_port=row["destination_port"],
        file_path=row["file_path"],
        registry_path=row["registry_path"],
        raw_json=json.loads(row["raw_json"]),
    )


def fetch_events(
    db_path: Path,
    *,
    dataset_id: str | None = None,
    event_id: int | None = None,
    host: str | None = None,
    limit: int | None = None,
) -> list[Event]:
    """Query normalised events from SQLite with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if dataset_id is not None:
        clauses.append("dataset_id = ?")
        params.append(dataset_id)
    if event_id is not None:
        clauses.append("event_id = ?")
        params.append(event_id)
    if host is not None:
        clauses.append("host = ?")
        params.append(host)

    sql = "SELECT * FROM events"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp ASC, id ASC"
    if limit is not None:
        sql += " LIMIT ?"
        params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [row_to_event(r) for r in rows]


def list_process_creation_events(
    db_path: Path, dataset_id: str | None = None, limit: int | None = None
) -> list[Event]:
    """Return Sysmon Event ID 1 (process creation) events ordered by time."""
    return fetch_events(db_path, dataset_id=dataset_id, event_id=1, limit=limit)


def persist_alerts(
    db_path: Path,
    alerts: list[Alert],
    *,
    dataset_id: str | None = None,
    replace_existing: bool = True,
) -> int:
    """Store generated Alerts in SQLite and return number of rows written."""
    with get_connection(db_path) as conn:
        if replace_existing:
            if dataset_id is not None:
                conn.execute("DELETE FROM alerts WHERE dataset_id = ?", (dataset_id,))
            else:
                conn.execute("DELETE FROM alerts")

        rows = [
            (
                a.alert_id,
                a.dataset_id,
                a.rule_id,
                a.rule_title,
                a.severity,
                json.dumps(a.matched_event_ids),
                json.dumps(a.matched_fields, ensure_ascii=False),
                json.dumps(a.technique_ids),
                json.dumps(a.tactic_ids),
                a.host,
                a.timestamp.isoformat(),
                a.confidence,
                json.dumps([f.model_dump() for f in a.injection_findings]),
            )
            for a in alerts
        ]
        conn.executemany(
            """
            INSERT OR REPLACE INTO alerts (
                alert_id, dataset_id, rule_id, rule_title, severity,
                matched_event_ids, matched_fields, technique_ids, tactic_ids,
                host, timestamp, confidence, injection_findings
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    return len(rows)


def row_to_alert(row: sqlite3.Row) -> Alert:
    """Convert a SQLite alerts row back into an Alert model."""
    return Alert(
        alert_id=row["alert_id"],
        dataset_id=row["dataset_id"],
        rule_id=row["rule_id"],
        rule_title=row["rule_title"],
        severity=row["severity"],
        matched_event_ids=json.loads(row["matched_event_ids"]),
        matched_fields=json.loads(row["matched_fields"]),
        technique_ids=json.loads(row["technique_ids"]),
        tactic_ids=json.loads(row["tactic_ids"]),
        host=row["host"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        confidence=float(row["confidence"]),
        injection_findings=[
            InjectionFinding.model_validate(item)
            for item in json.loads(row["injection_findings"])
        ],
    )


def fetch_alerts(db_path: Path, dataset_id: str | None = None) -> list[Alert]:
    """Retrieve stored Alerts from SQLite ordered chronologically."""
    sql = "SELECT * FROM alerts"
    params: list[Any] = []
    if dataset_id is not None:
        sql += " WHERE dataset_id = ?"
        params.append(dataset_id)
    sql += " ORDER BY timestamp ASC, alert_id ASC"

    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [row_to_alert(r) for r in rows]
