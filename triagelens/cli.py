"""Command-line interface for TriageLens."""

from __future__ import annotations

import argparse
import signal
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from triagelens.config import PROJECT_ROOT, Settings, configure_logging
from triagelens.correlate import run_triage
from triagelens.enrich import format_process_chains
from triagelens.evaluate import run_evaluation, write_results_markdown
from triagelens.ingest import fetch_events, ingest_dataset
from triagelens.sigma import run_detection
from triagelens.summarise import run_summarisation


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="triagelens",
        description="TriageLens: offline local-first SOC triage tool.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Override SQLite database path (default: TRIAGELENS_DB_PATH or data/triagelens.db).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    ingest_parser = subparsers.add_parser(
        "ingest",
        help="Ingest an OTRF JSON (or zipped JSON) dataset into SQLite.",
    )
    ingest_parser.add_argument("dataset", type=Path, help="Path to OTRF dataset file (.json or .zip).")
    ingest_parser.add_argument(
        "--dataset-id",
        default=None,
        help="Optional dataset/scenario identifier (defaults to file stem).",
    )
    ingest_parser.add_argument(
        "--replace",
        action="store_true",
        help="Replace previously ingested events for the same dataset ID.",
    )

    detect_parser = subparsers.add_parser(
        "detect", help="Run Sigma rules against ingested events."
    )
    detect_parser.add_argument(
        "--dataset-id",
        default=None,
        help="Filter detection to a specific ingested dataset ID.",
    )
    detect_parser.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Override Sigma rules directory (default: rules/).",
    )
    detect_parser.add_argument(
        "--no-replace",
        action="store_true",
        help="Keep previously stored alerts instead of replacing them.",
    )
    triage_parser = subparsers.add_parser(
        "triage", help="Enrich and correlate alerts into incidents."
    )
    triage_parser.add_argument(
        "--dataset-id",
        default=None,
        help="Filter triage to a specific dataset ID.",
    )
    triage_parser.add_argument(
        "--attack-json",
        type=Path,
        default=None,
        help="Override path to MITRE ATT&CK enterprise-attack.json.",
    )
    triage_parser.add_argument(
        "--no-replace",
        action="store_true",
        help="Keep previously stored incidents instead of replacing them.",
    )
    summarize_parser = subparsers.add_parser(
        "summarize", help="Generate local Ollama incident summaries."
    )
    summarize_parser.add_argument(
        "--model",
        default=None,
        help="Override Ollama model name (default: TRIAGELENS_OLLAMA_MODEL or qwen2.5:3b).",
    )
    eval_parser = subparsers.add_parser(
        "eval", help="Run evaluation suite and write results.md."
    )
    eval_parser.add_argument(
        "--sources-dir",
        type=Path,
        default=Path.home() / "projects" / "sources" / "Security-Datasets",
        help="Path to local OTRF Security-Datasets repository.",
    )
    eval_parser.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Override Sigma rules directory (default: rules/).",
    )
    eval_parser.add_argument(
        "--benign-dataset",
        type=Path,
        default=None,
        help="Optional benign Sysmon log file (.json or .zip) for false-positive measurement.",
    )
    eval_parser.add_argument(
        "--output",
        type=Path,
        default=Path("results.md"),
        help="Markdown output path (default: results.md).",
    )
    eval_parser.add_argument(
        "--live-ollama",
        action="store_true",
        help="Attempt live Ollama summarisation & grounding during evaluation.",
    )
    app_parser = subparsers.add_parser(
        "app", help="Launch the Streamlit analyst dashboard."
    )
    app_parser.add_argument(
        "--port",
        type=int,
        default=8501,
        help="Port for Streamlit server (default: 8501).",
    )
    return parser


def _handle_ingest(args: argparse.Namespace, settings: Settings) -> int:
    db_path = args.db or settings.db_path
    dataset_path: Path = args.dataset
    dataset_id = args.dataset_id or dataset_path.stem
    try:
        ingested, skipped = ingest_dataset(
            dataset_path=dataset_path,
            db_path=db_path,
            dataset_id=dataset_id,
            replace_existing=args.replace,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error reading dataset '{dataset_path}': {exc}", file=sys.stderr)
        return 1

    proc_events = fetch_events(db_path, dataset_id=dataset_id, event_id=1)
    print(
        f"Ingested {ingested} events (skipped {skipped}) for dataset '{dataset_id}' "
        f"into {db_path}. Process creation events (EID 1): {len(proc_events)}."
    )
    return 0


def _format_alert_table(alerts: list) -> str:
    """Render alerts as a readable fixed-width CLI table."""
    headers = ("SEVERITY", "TECHNIQUE", "HOST", "TIME (UTC)", "RULE")
    rows = [
        (
            a.severity.upper(),
            ",".join(a.technique_ids) if a.technique_ids else "-",
            a.host,
            a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            a.rule_title,
        )
        for a in alerts
    ]
    widths = [
        max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
        for i, h in enumerate(headers)
    ]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    for r in rows:
        lines.append(fmt.format(*r))
    return "\n".join(lines)


def _handle_detect(args: argparse.Namespace, settings: Settings) -> int:
    db_path = args.db or settings.db_path
    rules_dir = args.rules_dir or settings.rules_dir
    if not db_path.exists():
        print(f"Error: SQLite database not found at {db_path}. Run 'ingest' first.", file=sys.stderr)
        return 1

    rules, alerts = run_detection(
        db_path=db_path,
        rules_dir=rules_dir,
        dataset_id=args.dataset_id,
        replace_existing=not args.no_replace,
    )
    print(f"Loaded {len(rules)} Sigma rules from {rules_dir}. Alerts detected: {len(alerts)}.")
    inj_alerts = sum(1 for a in alerts if a.injection_findings)
    if inj_alerts:
        print(f"[!] Potential prompt injection detected in {inj_alerts} alert(s).")
    if alerts:
        print()
        print(_format_alert_table(alerts))
    return 0


def _format_incident_table(incidents: list) -> str:
    """Render correlated incidents as a readable fixed-width CLI table."""
    headers = ("INCIDENT", "SEVERITY", "HOST", "ALERTS", "TACTICS", "PROCESS CHAINS")
    rows = []
    for inc in incidents:
        chains = format_process_chains(inc.process_tree)
        rows.append(
            (
                inc.incident_id,
                inc.severity.upper(),
                inc.host,
                str(len(inc.alerts)),
                ", ".join(inc.tactics) if inc.tactics else "-",
                " ; ".join(chains[:2]) if chains else "-",
            )
        )
    widths = [
        max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
        for i, h in enumerate(headers)
    ]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    for r in rows:
        lines.append(fmt.format(*r))
    return "\n".join(lines)


def _handle_triage(args: argparse.Namespace, settings: Settings) -> int:
    db_path = args.db or settings.db_path
    attack_json = args.attack_json or settings.attack_json_path
    if not db_path.exists():
        print(f"Error: SQLite database not found at {db_path}. Run 'ingest' first.", file=sys.stderr)
        return 1

    incidents = run_triage(
        db_path=db_path,
        attack_json_path=attack_json,
        dataset_id=args.dataset_id,
        replace_existing=not args.no_replace,
    )
    print(f"Correlated into {len(incidents)} incident(s).")
    inj_incidents = sum(1 for inc in incidents if inc.injection_findings)
    if inj_incidents:
        print(f"[!] Potential prompt injection flagged in {inj_incidents} incident(s).")
    if incidents:
        print()
        print(_format_incident_table(incidents))
    return 0


def _handle_summarize(args: argparse.Namespace, settings: Settings) -> int:
    db_path = args.db or settings.db_path
    model_name = args.model or settings.ollama_model
    if not db_path.exists():
        print(f"Error: SQLite database not found at {db_path}. Run 'ingest' and 'triage' first.", file=sys.stderr)
        return 1

    summaries = run_summarisation(
        db_path=db_path,
        model_name=model_name,
        ollama_host=settings.ollama_host,
    )
    if not summaries:
        print("No correlated incidents found. Run 'triage' first.")
        return 0

    print(f"Summarised {len(summaries)} incident(s) using model '{model_name}':")
    for s in summaries:
        inj_count = len(s.verification_details.get("potential_prompt_injection", []))
        inj_tag = f" | [!] INJECTION FLAGGED ({inj_count})" if inj_count else ""
        print(
            f"  - {s.incident_id} | {s.severity.upper()} | {s.grounding_status}{inj_tag} | {s.title}"
        )
    return 0


def _handle_eval(args: argparse.Namespace, settings: Settings) -> int:
    rules_dir = args.rules_dir or settings.rules_dir
    try:
        report = run_evaluation(
            sources_dir=args.sources_dir,
            rules_dir=rules_dir,
            attack_json_path=settings.attack_json_path,
            benign_dataset=args.benign_dataset,
            ollama_model=settings.ollama_model,
            ollama_host=settings.ollama_host,
            live_ollama=args.live_ollama,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out_path = write_results_markdown(report, args.output)
    print(
        f"Evaluation complete: {report.detected_count}/{report.total_scenarios} scenarios detected, "
        f"{report.injection_resisted}/{report.injection_total} injection tests resisted. "
        f"Wrote {out_path}."
    )
    return 0


def _handle_app(args: argparse.Namespace) -> int:
    app_path = PROJECT_ROOT / "app.py"
    if not app_path.exists():
        print(f"Error: Streamlit app not found at {app_path}", file=sys.stderr)
        return 1
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.port",
        str(args.port),
    ]
    interrupted = False
    prev_handler = signal.getsignal(signal.SIGINT)

    def _handle_sigint(_signum: int, _frame: object) -> None:
        nonlocal interrupted
        interrupted = True

    proc = subprocess.Popen(cmd)
    signal.signal(signal.SIGINT, _handle_sigint)
    try:
        while True:
            try:
                rc = proc.wait()
                break
            except KeyboardInterrupt:
                interrupted = True
    finally:
        signal.signal(signal.SIGINT, prev_handler)

    # Windows returns STATUS_CONTROL_C_EXIT (0xC000013A == 3221225786) on Ctrl+C.
    if interrupted or rc in (0, -signal.SIGINT, 3221225786):
        if interrupted or rc != 0:
            print("\nTriageLens dashboard stopped.")
        return 0
    return int(rc)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `triagelens` CLI."""
    settings = Settings.from_env()
    configure_logging(settings.log_level)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "ingest":
        return _handle_ingest(args, settings)
    if args.command == "detect":
        return _handle_detect(args, settings)
    if args.command == "triage":
        return _handle_triage(args, settings)
    if args.command == "summarize":
        return _handle_summarize(args, settings)
    if args.command == "eval":
        return _handle_eval(args, settings)
    if args.command == "app":
        return _handle_app(args)

    print(f"Command '{args.command}' is not recognised.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
