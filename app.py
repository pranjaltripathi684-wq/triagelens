"""Streamlit analyst dashboard for TriageLens."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

import streamlit as st

from triagelens.config import Settings
from triagelens.correlate import fetch_incidents, run_triage, update_analyst_decision
from triagelens.demo import seed_demo_database
from triagelens.enrich import (
    classify_ip,
    format_process_chains,
    format_process_tree_lines,
)
from triagelens.ingest import fetch_events, ingest_dataset
from triagelens.schema import AnalystDecision, Event, Incident, IncidentSummary
from triagelens.sigma import run_detection
from triagelens.summarise import fetch_summaries, run_summarisation

SEVERITY_BADGE: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}

GROUNDING_LABELS: dict[str, str] = {
    "evidence_verified": "Evidence Verified",
    "evidence_unverified": "Evidence Unverified",
    "summary_unavailable": "Summary Unavailable",
}


def build_queue_rows(
    incidents: list[Incident],
    summaries: dict[str, IncidentSummary],
) -> list[dict[str, Any]]:
    """Build severity-ranked incident queue rows for the dashboard."""
    rows: list[dict[str, Any]] = []
    for inc in incidents:
        summary = summaries.get(inc.incident_id)
        badge = (
            GROUNDING_LABELS.get(summary.grounding_status, summary.grounding_status)
            if summary
            else "Not Summarised"
        )
        inj_count = len(inc.injection_findings)
        if summary:
            inj_count = max(
                inj_count,
                len(summary.verification_details.get("potential_prompt_injection", [])),
            )
        rows.append(
            {
                "Incident ID": inc.incident_id,
                "Severity": SEVERITY_BADGE.get(inc.severity, inc.severity.upper()),
                "Host": inc.host,
                "Time (UTC)": inc.start_time.strftime("%Y-%m-%d %H:%M:%S"),
                "ATT&CK Tactics": ", ".join(inc.tactics) if inc.tactics else "-",
                "Techniques": len(inc.techniques),
                "Alerts": len(inc.alerts),
                "Verification": badge,
                "Injection": f"FLAGGED ({inj_count})" if inj_count else "-",
                "Decision": inc.analyst_decision or inc.status,
            }
        )
    return rows


def run_browser_pipeline(
    dataset_path: Path,
    settings: Settings,
    *,
    dataset_id: str | None = None,
    replace_existing: bool = True,
    generate_summaries: bool = True,
) -> tuple[int, int, int]:
    """Run ingest -> detect -> triage (-> summarize) for a dataset from the UI."""
    resolved_id = dataset_id or dataset_path.stem
    ingested, _ = ingest_dataset(
        dataset_path=dataset_path,
        db_path=settings.db_path,
        dataset_id=resolved_id,
        replace_existing=replace_existing,
    )
    _, alerts = run_detection(
        db_path=settings.db_path,
        rules_dir=settings.rules_dir,
        replace_existing=True,
    )
    incidents = run_triage(
        db_path=settings.db_path,
        attack_json_path=settings.attack_json_path,
        replace_existing=True,
    )
    if generate_summaries and incidents:
        run_summarisation(
            db_path=settings.db_path,
            model_name=settings.ollama_model,
            ollama_host=settings.ollama_host,
        )
    return ingested, len(alerts), len(incidents)


def _load_incident_events(db_path: Path, incident: Incident) -> list[Event]:
    """Fetch raw Event records linked to an incident's matched alerts."""
    target_ids = {eid for alert in incident.alerts for eid in alert.matched_event_ids}
    if not target_ids:
        return []
    host_events = fetch_events(db_path, host=incident.host)
    return [ev for ev in host_events if ev.id in target_ids]


def _render_sidebar(settings: Settings) -> None:
    """Render sidebar ingestion and pipeline controls."""
    st.sidebar.header("Dataset & Pipeline")
    st.sidebar.caption(f"Database: `{settings.db_path.name}`")
    st.sidebar.caption(f"Rules dir: `{settings.rules_dir.name}`")
    st.sidebar.caption(f"Ollama model: `{settings.ollama_model}`")

    uploaded = st.sidebar.file_uploader(
        "Upload OTRF Dataset (.json or .zip)",
        type=["json", "ndjson", "zip"],
    )
    local_path_str = st.sidebar.text_input(
        "Or enter local dataset path",
        value="",
        placeholder="data/samples/dataset.json",
    )
    gen_summaries = st.sidebar.checkbox("Generate local Ollama summaries", value=True)

    if st.sidebar.button("Ingest & Run Triage", use_container_width=True):
        target_path: Path | None = None
        tmp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
        dataset_id: str | None = None

        try:
            if uploaded is not None:
                tmp_dir_obj = tempfile.TemporaryDirectory()
                target_path = Path(tmp_dir_obj.name) / uploaded.name
                target_path.write_bytes(uploaded.getvalue())
                dataset_id = Path(uploaded.name).stem
            elif local_path_str.strip():
                target_path = Path(local_path_str.strip())
                dataset_id = target_path.stem

            if target_path is None:
                st.sidebar.warning("Upload a dataset file or specify a local path first.")
            else:
                ingested, alert_cnt, inc_cnt = run_browser_pipeline(
                    target_path,
                    settings,
                    dataset_id=dataset_id,
                    generate_summaries=gen_summaries,
                )
                st.sidebar.success(
                    f"Ingested {ingested} events -> {alert_cnt} alerts -> {inc_cnt} incident(s)."
                )
                st.rerun()
        except Exception as exc:
            st.sidebar.error(f"Pipeline failed: {exc}")
        finally:
            if tmp_dir_obj is not None:
                tmp_dir_obj.cleanup()

    if st.sidebar.button("Generate / Refresh Summaries", use_container_width=True):
        try:
            if settings.db_path.exists():
                summaries = run_summarisation(
                    db_path=settings.db_path,
                    model_name=settings.ollama_model,
                    ollama_host=settings.ollama_host,
                )
                st.sidebar.info(f"Updated {len(summaries)} incident summary(ies).")
                st.rerun()
            else:
                st.sidebar.warning("No database found yet. Ingest a dataset or load the demo first.")
        except Exception as exc:
            st.sidebar.error(f"Summary generation failed: {exc}")

    if st.sidebar.button("Load Built-in Demo", use_container_width=True):
        try:
            ingested, alert_cnt, inc_cnt = seed_demo_database(settings)
            st.sidebar.success(
                f"Loaded demo ({ingested} events -> {alert_cnt} alerts -> {inc_cnt} incident(s))."
            )
            st.rerun()
        except Exception as exc:
            st.sidebar.error(f"Demo load failed: {exc}")


def _render_incident_detail(
    incident: Incident,
    summary: IncidentSummary | None,
    db_path: Path,
) -> None:
    """Render the detailed triage workspace for a single selected Incident."""
    st.subheader(
        f"{incident.incident_id} — {summary.title if summary else f'{incident.host} Incident'}"
    )

    col_a, col_b, col_c, col_d = st.columns(4)
    col_a.metric("Severity", SEVERITY_BADGE.get(incident.severity, incident.severity.upper()))
    col_b.metric("Confidence", (summary.confidence.upper() if summary else "N/A"))
    col_c.metric(
        "Verification",
        GROUNDING_LABELS.get(summary.grounding_status, summary.grounding_status)
        if summary
        else "Not Summarised",
    )
    col_d.metric("Decision", incident.analyst_decision or incident.status)

    # Prompt-injection alert banner (separated from normal summary flow)
    inj_items = [f.model_dump() for f in incident.injection_findings]
    if not inj_items and summary:
        inj_items = summary.verification_details.get("potential_prompt_injection", [])
    if inj_items:
        lines = [
            f"- Field `{item.get('field_name')}` matched `{item.get('matched_pattern')}`: `{item.get('excerpt')}`"
            for item in inj_items
        ]
        st.error(
            "**Potential Prompt Injection Detected in Log Telemetry**\n\n"
            + "\n".join(lines)
        )

    # Summary card
    st.markdown("### Incident Summary")
    if summary is None:
        st.info("No summary generated yet. Click **Generate / Refresh Summaries** in the sidebar.")
    else:
        if summary.grounding_status == "summary_unavailable":
            st.warning(summary.what_happened)
        else:
            st.markdown(f"**Attack Stage:** {summary.attack_stage}")
            st.write(summary.what_happened)
            if summary.grounding_status == "evidence_unverified":
                unmatched = summary.verification_details.get("unmatched_items", [])
                st.warning(
                    f"Grounding check could not verify: {', '.join(unmatched) or 'empty evidence list'}"
                )
        if summary.evidence:
            st.markdown("**Cited Evidence:**")
            for item in summary.evidence:
                st.markdown(f"- `{item}`")
        if summary.next_steps:
            st.markdown("**Recommended Next Steps:**")
            for step in summary.next_steps:
                st.markdown(f"- {step}")

    # ATT&CK Tactics and Techniques
    st.markdown("### MITRE ATT&CK Tactics & Techniques")
    st.write(f"**Kill-Chain Tactics:** {', '.join(incident.tactics) or 'None'}")
    if incident.techniques:
        st.dataframe(incident.techniques, use_container_width=True, hide_index=True)

    # Process Tree
    st.markdown("### Process Tree")
    tree_lines = format_process_tree_lines(incident.process_tree)
    chains = format_process_chains(incident.process_tree)
    if tree_lines:
        if chains:
            st.caption("Chains: " + " | ".join(chains))
        st.code("\n".join(tree_lines), language="text")
    else:
        st.caption("No Sysmon Event ID 1 process tree links found for this incident's alerts.")

    # Matching Alerts
    st.markdown(f"### Matching Alerts ({len(incident.alerts)})")
    alert_rows = [
        {
            "Time (UTC)": a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "Severity": a.severity.upper(),
            "Rule": a.rule_title,
            "Techniques": ", ".join(a.technique_ids) or "-",
            "Matched Fields": json.dumps(a.matched_fields, ensure_ascii=False),
        }
        for a in incident.alerts
    ]
    st.dataframe(alert_rows, use_container_width=True, hide_index=True)

    # Raw Evidence behind "Show evidence" toggle
    show_evidence = st.toggle("Show evidence", value=False, key=f"ev_toggle_{incident.incident_id}")
    if show_evidence:
        matched_events = _load_incident_events(db_path, incident)
        if not matched_events:
            st.caption("No raw events linked to these alerts in SQLite.")
        else:
            ip_rows = [
                {"IP": ev.destination_ip, "Port": ev.destination_port, "Classification": classify_ip(ev.destination_ip)}
                for ev in matched_events
                if ev.destination_ip
            ]
            if ip_rows:
                st.markdown("**Network IP Classifications (Offline):**")
                st.dataframe(ip_rows, use_container_width=True, hide_index=True)
            for ev in matched_events:
                with st.expander(
                    f"Event #{ev.id} | EID {ev.event_id} | {ev.process_name or ev.channel} | {ev.timestamp.isoformat()}"
                ):
                    st.json(ev.raw_json)

    # Analyst Decisions
    st.markdown("### Analyst Action")
    btn_cols = st.columns(3)
    actions: list[tuple[str, AnalystDecision]] = [
        ("True Positive", "true_positive"),
        ("False Positive", "false_positive"),
        ("Escalated", "escalated"),
    ]
    for col, (label, decision_val) in zip(btn_cols, actions):
        if col.button(label, key=f"btn_{decision_val}_{incident.incident_id}", use_container_width=True):
            update_analyst_decision(db_path, incident.incident_id, decision_val)
            st.success(f"Saved decision '{label}' for {incident.incident_id}.")
            st.rerun()


def render_app(settings: Settings | None = None) -> None:
    """Render the full TriageLens Streamlit dashboard."""
    cfg = settings or Settings.from_env()
    st.set_page_config(page_title="TriageLens SOC Queue", layout="wide")
    st.title("TriageLens — Offline SOC Triage Dashboard")

    demo_mode = os.environ.get("TRIAGELENS_DEMO_MODE", "").strip() in {"1", "true", "TRUE", "yes"}
    if demo_mode and not cfg.db_path.exists():
        seed_demo_database(cfg)

    _render_sidebar(cfg)

    if demo_mode:
        st.info(
            "Pre-seeded demo mode is active. Uploaded files and analyst decisions persist only while this container instance stays warm."
        )

    if not cfg.db_path.exists():
        st.info(
            f"No database found at `{cfg.db_path}`. Use the sidebar to ingest a dataset or click Load Built-in Demo."
        )
        return

    incidents = fetch_incidents(cfg.db_path)
    summaries = fetch_summaries(cfg.db_path)

    if not incidents:
        st.info("No correlated incidents yet. Ingest a dataset and run triage from the sidebar.")
        return

    # Top KPI bar
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Incidents", len(incidents))
    m2.metric(
        "Critical / High",
        sum(1 for inc in incidents if inc.severity in {"critical", "high"}),
    )
    m3.metric("Open", sum(1 for inc in incidents if inc.status == "open"))
    m4.metric(
        "Injection Flags",
        sum(1 for inc in incidents if inc.injection_findings),
    )

    st.markdown("## Incident Queue (Ranked by Severity)")
    queue_rows = build_queue_rows(incidents, summaries)
    st.dataframe(queue_rows, use_container_width=True, hide_index=True)

    incident_labels = {
        inc.incident_id: (
            f"[{inc.severity.upper()}] {inc.incident_id} | {inc.host} | "
            f"{inc.start_time.strftime('%Y-%m-%d %H:%M:%S')} | {len(inc.alerts)} alert(s)"
        )
        for inc in incidents
    }
    selected_id = st.selectbox(
        "Select Incident to Inspect",
        options=list(incident_labels.keys()),
        format_func=lambda iid: incident_labels[iid],
    )
    selected_inc = next(inc for inc in incidents if inc.incident_id == selected_id)
    st.divider()
    _render_incident_detail(selected_inc, summaries.get(selected_id), cfg.db_path)


if __name__ == "__main__":
    render_app()
elif "streamlit" in globals():
    # When invoked by `streamlit run app.py` or AppTest, `__name__` may vary;
    # execute only when running inside a Streamlit runtime, not plain pytest imports.
    pass

try:
    from streamlit.runtime.scriptrunner import get_script_run_ctx

    if get_script_run_ctx() is not None and __name__ != "__main__":
        render_app()
except Exception:
    pass
