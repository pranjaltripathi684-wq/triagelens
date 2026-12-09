"""Alert correlation, kill-chain ordering, and deterministic severity scoring."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from triagelens.enrich import (
    enrich_techniques,
    extract_incident_process_tree,
    load_attack_lookup,
)
from triagelens.ingest import fetch_alerts, fetch_events, get_connection, row_to_alert
from triagelens.schema import (
    Alert,
    AnalystDecision,
    Event,
    Incident,
    InjectionFinding,
    KILL_CHAIN_ORDER,
    ProcessNode,
    RANK_TO_SEVERITY,
    SEVERITY_RANK,
    SeverityLevel,
)

logger = logging.getLogger(__name__)

CORRELATION_WINDOW = timedelta(minutes=15)
KILL_CHAIN_INDEX = {tactic: idx for idx, tactic in enumerate(KILL_CHAIN_ORDER)}


def order_tactics(tactics: set[str] | list[str]) -> list[str]:
    """Sort ATT&CK tactics according to MITRE kill-chain progression."""
    unique = {t.strip().lower() for t in tactics if t and t.strip()}
    return sorted(
        unique,
        key=lambda t: (KILL_CHAIN_INDEX.get(t, len(KILL_CHAIN_ORDER)), t),
    )


def calculate_incident_severity(
    alerts: list[Alert],
    ordered_tactics: list[str],
) -> SeverityLevel:
    """Compute deterministic rule-derived incident severity from alert and tactic signals."""
    if not alerts:
        return "low"

    score = max(SEVERITY_RANK[a.severity] for a in alerts)

    if len(ordered_tactics) >= 3:
        score += 1

    has_cred_access = "credential-access" in ordered_tactics or any(
        tid.upper().startswith("T1003")
        for a in alerts
        for tid in a.technique_ids
    )
    if has_cred_access:
        score += 1

    distinct_rules = {a.rule_id for a in alerts}
    if len(alerts) >= 4 and len(distinct_rules) >= 2:
        score += 1

    clamped = min(max(score, 1), 4)
    return RANK_TO_SEVERITY[clamped]


def correlate_alerts(
    alerts: list[Alert],
    events: list[Event],
    attack_lookup: dict[str, dict[str, Any]] | None = None,
    *,
    window: timedelta = CORRELATION_WINDOW,
) -> list[Incident]:
    """Group alerts by host within a 15-minute window and enrich into Incidents."""
    if not alerts:
        return []

    lookup = attack_lookup or {}
    events_by_host: dict[str, list[Event]] = {}
    for ev in events:
        events_by_host.setdefault(ev.host, []).append(ev)

    alerts_by_host: dict[str, list[Alert]] = {}
    for alert in alerts:
        alerts_by_host.setdefault(alert.host, []).append(alert)

    incidents: list[Incident] = []

    for host, host_alerts in sorted(alerts_by_host.items()):
        sorted_alerts = sorted(host_alerts, key=lambda a: (a.timestamp, a.alert_id))
        clusters: list[list[Alert]] = []
        current_cluster: list[Alert] = [sorted_alerts[0]]
        cluster_end = sorted_alerts[0].timestamp

        for alert in sorted_alerts[1:]:
            if alert.timestamp - cluster_end <= window:
                current_cluster.append(alert)
                if alert.timestamp > cluster_end:
                    cluster_end = alert.timestamp
            else:
                clusters.append(current_cluster)
                current_cluster = [alert]
                cluster_end = alert.timestamp
        clusters.append(current_cluster)

        host_events = events_by_host.get(host, [])

        for cluster in clusters:
            start_time = min(a.timestamp for a in cluster)
            end_time = max(a.timestamp for a in cluster)

            raw_tids: list[str] = []
            tactic_set: set[str] = set()
            inj_findings: list[InjectionFinding] = []

            for a in cluster:
                raw_tids.extend(a.technique_ids)
                tactic_set.update(a.tactic_ids)
                for tid in a.technique_ids:
                    info = lookup.get(tid.upper())
                    if info:
                        tactic_set.update(info.get("tactics") or [])
                inj_findings.extend(a.injection_findings)

            techniques = enrich_techniques(raw_tids, lookup)
            tactics = order_tactics(tactic_set)
            severity = calculate_incident_severity(cluster, tactics)
            process_tree = extract_incident_process_tree(host_events, cluster)

            inc_uuid = uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{host}:{start_time.isoformat()}:{','.join(a.alert_id for a in cluster)}",
            )
            incident_id = f"INC-{str(inc_uuid)[:8].upper()}"

            incidents.append(
                Incident(
                    incident_id=incident_id,
                    host=host,
                    start_time=start_time,
                    end_time=end_time,
                    alerts=cluster,
                    techniques=techniques,
                    tactics=tactics,
                    process_tree=process_tree,
                    severity=severity,
                    status="open",
                    analyst_decision=None,
                    injection_findings=inj_findings,
                )
            )

    incidents.sort(
        key=lambda inc: (-SEVERITY_RANK[inc.severity], inc.start_time, inc.incident_id)
    )
    return incidents


def persist_incidents(
    db_path: Path,
    incidents: list[Incident],
    *,
    replace_existing: bool = True,
) -> int:
    """Persist correlated Incidents and alert links into SQLite."""
    with get_connection(db_path) as conn:
        if replace_existing:
            conn.execute("DELETE FROM incident_alerts")
            conn.execute("DELETE FROM incidents")

        for inc in incidents:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, host, start_time, end_time, techniques,
                    tactics, process_tree, severity, status,
                    analyst_decision, decision_updated_at, injection_findings
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc.incident_id,
                    inc.host,
                    inc.start_time.isoformat(),
                    inc.end_time.isoformat(),
                    json.dumps(inc.techniques, ensure_ascii=False),
                    json.dumps(inc.tactics, ensure_ascii=False),
                    json.dumps([n.model_dump(mode="json") for n in inc.process_tree]),
                    inc.severity,
                    inc.status,
                    inc.analyst_decision,
                    None,
                    json.dumps([f.model_dump(mode="json") for f in inc.injection_findings]),
                ),
            )
            for alert in inc.alerts:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id)
                    VALUES (?, ?)
                    """,
                    (inc.incident_id, alert.alert_id),
                )
        conn.commit()
    return len(incidents)


def fetch_incidents(db_path: Path) -> list[Incident]:
    """Load correlated Incidents with their linked Alerts from SQLite."""
    with get_connection(db_path) as conn:
        inc_rows = conn.execute("SELECT * FROM incidents").fetchall()
        incidents: list[Incident] = []

        for row in inc_rows:
            alert_rows = conn.execute(
                """
                SELECT a.* FROM alerts a
                JOIN incident_alerts ia ON a.alert_id = ia.alert_id
                WHERE ia.incident_id = ?
                ORDER BY a.timestamp ASC, a.alert_id ASC
                """,
                (row["incident_id"],),
            ).fetchall()
            alerts = [row_to_alert(ar) for ar in alert_rows]
            process_tree = [
                ProcessNode.model_validate(item)
                for item in json.loads(row["process_tree"])
            ]
            injection_findings = [
                InjectionFinding.model_validate(item)
                for item in json.loads(row["injection_findings"])
            ]
            incidents.append(
                Incident(
                    incident_id=row["incident_id"],
                    host=row["host"],
                    start_time=datetime.fromisoformat(row["start_time"]),
                    end_time=datetime.fromisoformat(row["end_time"]),
                    alerts=alerts,
                    techniques=json.loads(row["techniques"]),
                    tactics=json.loads(row["tactics"]),
                    process_tree=process_tree,
                    severity=row["severity"],
                    status=row["status"],
                    analyst_decision=row["analyst_decision"],
                    injection_findings=injection_findings,
                )
            )

    incidents.sort(
        key=lambda inc: (-SEVERITY_RANK[inc.severity], inc.start_time, inc.incident_id)
    )
    return incidents


def update_analyst_decision(
    db_path: Path,
    incident_id: str,
    decision: AnalystDecision,
) -> None:
    """Persist an analyst triage decision (`true_positive`, `false_positive`, `escalated`)."""
    now = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE incidents
            SET analyst_decision = ?, status = 'triaged', decision_updated_at = ?
            WHERE incident_id = ?
            """,
            (decision, now, incident_id),
        )
        if cur.rowcount == 0:
            raise ValueError(f"Incident not found: {incident_id}")
        conn.commit()


def run_triage(
    db_path: Path,
    *,
    attack_json_path: Path | None = None,
    dataset_id: str | None = None,
    replace_existing: bool = True,
) -> list[Incident]:
    """Enrich and correlate alerts from SQLite into Incidents and persist them."""
    alerts = fetch_alerts(db_path, dataset_id=dataset_id)
    events = fetch_events(db_path, dataset_id=dataset_id)
    attack_lookup = load_attack_lookup(attack_json_path)
    incidents = correlate_alerts(alerts, events, attack_lookup=attack_lookup)
    persist_incidents(db_path, incidents, replace_existing=replace_existing)
    return incidents
