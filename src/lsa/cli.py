"""Command-line interface entry point for Linux Security Analytics (LSA)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import sys
import time

from lsa import __version__
from lsa.collectors import IngestionService
from lsa.config import AppConfig, load_config
from lsa.engine import (
    AnalysisService,
    RuleValidationError,
    load_correlation_rules,
    load_detection_rules,
)
from lsa.env_check import run_environment_checks
from lsa.storage import AlertRepository, CheckpointRepository, Database, EventRepository


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lsa",
        description="Linux Security Analytics (LSA) - Rule-based Linux security log analyzer.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # lsa check-env
    check_env_parser = subparsers.add_parser(
        "check-env",
        help="Verify non-root execution, runtime versions, and read access to log sources.",
    )
    check_env_parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to YAML configuration file (defaults to config/lsa.yaml if present).",
    )

    # lsa init
    init_parser = subparsers.add_parser(
        "init",
        help="Initialize the SQLite database schema idempotently.",
    )
    init_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    init_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")

    # lsa ingest
    ingest_parser = subparsers.add_parser(
        "ingest",
        help="Collect and normalize logs into SQLite (live incremental or offline --file).",
    )
    ingest_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    ingest_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")
    ingest_parser.add_argument(
        "--source",
        choices=("all", "ssh", "journald", "auditd"),
        default="all",
        help="Log source to ingest (default: all).",
    )
    ingest_parser.add_argument(
        "--file",
        dest="input_file",
        type=Path,
        default=None,
        help="Ingest an offline log file instead of live system logs (requires specific --source).",
    )
    ingest_parser.add_argument(
        "--since",
        type=str,
        default=None,
        help="Initial Journald time window (e.g. '2 hours ago') when no checkpoint exists.",
    )
    ingest_parser.add_argument(
        "--journald-limit",
        type=int,
        default=5000,
        help="Max entries on initial Journald read when no checkpoint/--since is set (default: 5000).",
    )

    # lsa events
    events_parser = subparsers.add_parser(
        "events",
        help="Query normalized security events stored in SQLite.",
    )
    events_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    events_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")
    events_parser.add_argument("--source", choices=("ssh", "journald", "auditd"), default=None)
    events_parser.add_argument("--type", dest="event_type", type=str, default=None)
    events_parser.add_argument("--category", type=str, default=None)
    events_parser.add_argument("--outcome", choices=("success", "failure", "unknown"), default=None)
    events_parser.add_argument("--user", dest="username", type=str, default=None)
    events_parser.add_argument("--ip", dest="src_ip", type=str, default=None)
    events_parser.add_argument("--audit-key", type=str, default=None)
    events_parser.add_argument("--since", type=str, default=None, help="UTC ISO-8601 lower bound.")
    events_parser.add_argument("--until", type=str, default=None, help="UTC ISO-8601 upper bound.")
    events_parser.add_argument("--limit", type=int, default=20, help="Max events to show (default: 20).")
    events_parser.add_argument("--raw", action="store_true", help="Show raw log lines for each event.")

    # lsa rules
    rules_parser = subparsers.add_parser(
        "rules",
        help="Validate and list configured YAML detection and correlation rules.",
    )
    rules_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    rules_parser.add_argument(
        "--all",
        dest="include_disabled",
        action="store_true",
        help="Include disabled rules in output.",
    )

    # lsa analyze
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Run Detection and Correlation engines on stored events and persist alerts.",
    )
    analyze_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    analyze_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")
    analyze_parser.add_argument("--since", type=str, default=None, help="UTC ISO-8601 lower bound.")
    analyze_parser.add_argument("--until", type=str, default=None, help="UTC ISO-8601 upper bound.")
    analyze_parser.add_argument("--limit", type=int, default=50000, help="Max events to scan.")

    # lsa run
    run_parser = subparsers.add_parser(
        "run",
        help="Run full pipeline (ingest -> analyze) once or continuously with --watch.",
    )
    run_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    run_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")
    run_parser.add_argument("--watch", action="store_true", help="Continuously poll on an interval.")
    run_parser.add_argument(
        "--interval",
        type=float,
        default=10.0,
        help="Polling interval in seconds when --watch is enabled (default: 10).",
    )
    run_parser.add_argument(
        "--iterations",
        type=int,
        default=None,
        help="Optional max cycle count when --watch is enabled (useful for bounded runs).",
    )
    run_parser.add_argument("--since", type=str, default=None, help="Initial Journald window.")
    run_parser.add_argument("--journald-limit", type=int, default=5000)

    # lsa alerts
    alerts_parser = subparsers.add_parser(
        "alerts",
        help="List generated security alerts.",
    )
    alerts_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    alerts_parser.add_argument("--db", type=Path, default=None, help="Override SQLite DB path.")
    alerts_parser.add_argument(
        "--status",
        choices=("open", "acknowledged", "resolved", "false_positive"),
        default=None,
    )
    alerts_parser.add_argument(
        "--severity",
        choices=("low", "medium", "high", "critical"),
        default=None,
    )
    alerts_parser.add_argument(
        "--engine",
        dest="engine_type",
        choices=("detection", "correlation"),
        default=None,
    )
    alerts_parser.add_argument("--rule-id", type=str, default=None)
    alerts_parser.add_argument("--limit", type=int, default=50)

    # lsa alert (show / update)
    alert_parser = subparsers.add_parser(
        "alert",
        help="Inspect or update an individual alert and its evidence timeline.",
    )
    alert_sub = alert_parser.add_subparsers(dest="alert_action", required=True)

    alert_show = alert_sub.add_parser("show", help="Show alert details and evidence events.")
    alert_show.add_argument("alert_id", type=int, help="Numeric alert ID.")
    alert_show.add_argument("--config", type=Path, default=None)
    alert_show.add_argument("--db", type=Path, default=None)
    alert_show.add_argument("--raw", action="store_true", help="Include raw log lines of evidence.")

    alert_update = alert_sub.add_parser("update", help="Update triage status and analyst note.")
    alert_update.add_argument("alert_id", type=int, help="Numeric alert ID.")
    alert_update.add_argument(
        "--status",
        required=True,
        choices=("open", "acknowledged", "resolved", "false_positive"),
    )
    alert_update.add_argument("--note", type=str, default=None, help="Optional analyst note.")
    alert_update.add_argument("--config", type=Path, default=None)
    alert_update.add_argument("--db", type=Path, default=None)

    # lsa stats
    stats_parser = subparsers.add_parser(
        "stats",
        help="Display summary statistics for events, alerts, top IPs/users, and checkpoints.",
    )
    stats_parser.add_argument("--config", type=Path, default=None)
    stats_parser.add_argument("--db", type=Path, default=None)

    return parser


def _resolve_config_and_db(
    config_path: Path | None,
    db_override: Path | None,
) -> tuple[AppConfig, Database]:
    config = load_config(config_path)
    db_path = db_override if db_override is not None else config.database.path
    return config, Database(db_path)


def _truncate(text: str | None, max_len: int) -> str:
    if not text:
        return "-"
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _cmd_check_env(config_path: Path | None) -> int:
    try:
        config = load_config(config_path)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    results = run_environment_checks(config)
    has_failure = False

    print("LSA Environment Readiness Check")
    print("=" * 60)
    for result in results:
        print(f"[{result.status:<4}] {result.name}: {result.detail}")
        if result.remediation:
            print(f"       -> Action: {result.remediation}")
        if result.status == "FAIL":
            has_failure = True

    print("=" * 60)
    if has_failure:
        print("Result: NOT READY (one or more required checks failed).")
        return 1

    print("Result: READY for non-root log collection.")
    return 0


def _cmd_init(config_path: Path | None, db_override: Path | None) -> int:
    try:
        _, db = _resolve_config_and_db(config_path, db_override)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    info = db.initialize()

    print("LSA Database Initialized")
    print("=" * 60)
    print(f"Database path  : {info['path']}")
    print(f"Schema version : {info['schema_version']}")
    print(f"Journal mode   : {info['journal_mode']}")
    print(f"Foreign keys   : {info['foreign_keys']}")
    print(f"Tables         : {', '.join(info['tables'])}")
    print("=" * 60)
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    if args.input_file is not None and args.source == "all":
        print(
            "[ERROR] --file requires a specific --source (ssh, journald, or auditd).",
            file=sys.stderr,
        )
        return 2

    try:
        config, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    service = IngestionService(config, db)

    t0 = time.perf_counter()
    if args.input_file is not None:
        stats_list = [service.ingest_file(args.source, args.input_file)]
    else:
        sources = None if args.source == "all" else [args.source]
        stats_list = service.ingest_live(
            sources=sources,
            journald_since=args.since,
            journald_limit=args.journald_limit,
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    has_error = False
    print("LSA Log Ingestion Summary")
    print("=" * 78)
    print(f"{'SOURCE':<10} {'LINES':>8} {'PARSED':>8} {'INSERTED':>10} {'SKIPPED':>9}  STATUS")
    print("-" * 78)
    for st in stats_list:
        if st.error:
            has_error = True
            status_text = f"ERROR: {st.error}"
        elif st.rotated:
            status_text = "OK (log rotated)"
        else:
            status_text = "OK"
        print(
            f"{st.source:<10} {st.lines_read:>8} {st.events_parsed:>8} "
            f"{st.events_inserted:>10} {st.events_skipped:>9}  {status_text}"
        )
    print("=" * 78)
    print(f"Elapsed: {elapsed_ms:.1f} ms")
    return 1 if has_error else 0


def _cmd_events(args: argparse.Namespace) -> int:
    try:
        _, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    repo = EventRepository(db)
    try:
        events = repo.query(
            source=args.source,
            event_type=args.event_type,
            category=args.category,
            outcome=args.outcome,
            username=args.username,
            src_ip=args.src_ip,
            audit_key=args.audit_key,
            since=args.since,
            until=args.until,
            limit=args.limit,
        )
    except ValueError as exc:
        print(f"[ERROR] Invalid query parameter: {exc}", file=sys.stderr)
        return 2

    if not events:
        print("No matching events found.")
        return 0

    print(
        f"{'ID':>5} {'TIMESTAMP (UTC)':<27} {'SRC':<8} {'EVENT_TYPE':<22} "
        f"{'USER':<12} {'SRC_IP':<15} DETAIL"
    )
    print("-" * 112)
    for ev in events:
        detail = ev.command or ev.target_path or ev.audit_key or ev.outcome
        print(
            f"{ev.id or 0:>5} {ev.timestamp:<27} {ev.source:<8} "
            f"{_truncate(ev.event_type, 22):<22} {_truncate(ev.username, 12):<12} "
            f"{_truncate(ev.src_ip, 15):<15} {_truncate(detail, 32)}"
        )
        if args.raw:
            for raw_line in ev.raw_log.splitlines():
                print(f"      RAW: {raw_line}")
    print("-" * 112)
    print(f"Showing {len(events)} event(s) (total in DB: {repo.total_count()}).")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
        det_rules = load_detection_rules(
            config.rules.detection_dir,
            include_disabled=args.include_disabled,
        )
        cor_rules = load_correlation_rules(
            config.rules.correlation_dir,
            include_disabled=args.include_disabled,
        )
    except (FileNotFoundError, ValueError, RuleValidationError) as exc:
        print(f"[ERROR] Failed to load rules: {exc}", file=sys.stderr)
        return 2

    print("LSA Detection Rules")
    print("=" * 98)
    print(f"{'ID':<9} {'SEVERITY':<9} {'TYPE':<19} {'MITRE':<12} {'ENABLED':<8} NAME")
    print("-" * 98)
    for r in det_rules:
        mitre = r.mitre_technique or "-"
        enabled_str = "yes" if r.enabled else "no"
        print(
            f"{r.id:<9} {r.severity:<9} {r.rule_type:<19} {mitre:<12} {enabled_str:<8} {r.name}"
        )
    print("=" * 98)
    print(f"Loaded {len(det_rules)} detection rule(s) from {config.rules.detection_dir}.\n")

    print("LSA Correlation Rules")
    print("=" * 98)
    print(f"{'ID':<9} {'SEVERITY':<9} {'STEPS / WINDOW':<19} {'MITRE':<12} {'ENABLED':<8} NAME")
    print("-" * 98)
    for r in cor_rules:
        mitre = r.mitre_technique or "-"
        enabled_str = "yes" if r.enabled else "no"
        spec = f"{len(r.steps)} steps / {r.window_seconds}s"
        print(f"{r.id:<9} {r.severity:<9} {spec:<19} {mitre:<12} {enabled_str:<8} {r.name}")
    print("=" * 98)
    print(f"Loaded {len(cor_rules)} correlation rule(s) from {config.rules.correlation_dir}.")
    return 0


def _print_analysis_result(res) -> None:
    print("LSA Analysis Summary")
    print("=" * 78)
    print(f"Events scanned      : {res.events_scanned}")
    print(
        f"Rules evaluated     : {res.detection_rules_loaded} detection, "
        f"{res.correlation_rules_loaded} correlation"
    )
    print(
        f"Findings generated  : {res.detection_findings} detection, "
        f"{res.correlation_findings} correlation"
    )
    print(
        f"Alerts persisted    : {res.alerts_created} created, "
        f"{res.alerts_updated} updated, {res.alerts_unchanged} unchanged (deduplicated)"
    )
    print(f"Analysis latency    : {res.elapsed_ms:.2f} ms")
    print("=" * 78)
    if res.alerts:
        print(f"{'ID':>4} {'SEVERITY':<9} {'ENGINE':<12} {'RULE':<8} {'ENTITY':<20} SUMMARY")
        print("-" * 78)
        for al in res.alerts:
            print(
                f"{al.id or 0:>4} {al.severity.upper():<9} {al.engine_type:<12} "
                f"{al.rule_id:<8} {_truncate(al.entity_value, 20):<20} {_truncate(al.summary, 42)}"
            )


def _cmd_analyze(args: argparse.Namespace) -> int:
    try:
        config, db = _resolve_config_and_db(args.config, args.db)
        db.initialize()
        res = AnalysisService(config, db).analyze(
            since=args.since,
            until=args.until,
            limit=args.limit,
        )
    except (FileNotFoundError, ValueError, RuleValidationError) as exc:
        print(f"[ERROR] Analysis failed: {exc}", file=sys.stderr)
        return 2

    _print_analysis_result(res)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        print("[ERROR] --interval must be > 0.", file=sys.stderr)
        return 2

    try:
        config, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    ingest_service = IngestionService(config, db)
    analysis_service = AnalysisService(config, db)

    cycle = 0
    try:
        while True:
            cycle += 1
            t0 = time.perf_counter()
            stats = ingest_service.ingest_live(
                journald_since=args.since if cycle == 1 else None,
                journald_limit=args.journald_limit,
            )
            res = analysis_service.analyze()
            total_ms = (time.perf_counter() - t0) * 1000.0

            inserted = sum(st.events_inserted for st in stats)
            errors = [st for st in stats if st.error]
            print(
                f"[Cycle {cycle}] ingested={inserted} new event(s) | "
                f"alerts: +{res.alerts_created} created, {res.alerts_updated} updated, "
                f"{res.alerts_unchanged} unchanged | total={total_ms:.1f} ms"
            )
            for err_st in errors:
                print(f"  [WARN] {err_st.source}: {err_st.error}", file=sys.stderr)
            for al in res.alerts:
                print(
                    f"  -> ALERT #{al.id} [{al.severity.upper()}] {al.rule_id} "
                    f"({al.entity_type}={al.entity_value}): {al.summary}"
                )

            if not args.watch:
                break
            if args.iterations is not None and cycle >= args.iterations:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped watch mode cleanly.")
    except (FileNotFoundError, ValueError, RuleValidationError) as exc:
        print(f"[ERROR] Pipeline run failed: {exc}", file=sys.stderr)
        return 2

    return 0


def _cmd_alerts(args: argparse.Namespace) -> int:
    try:
        _, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    repo = AlertRepository(db)
    alerts = repo.list_alerts(
        status=args.status,
        severity=args.severity,
        engine_type=args.engine_type,
        rule_id=args.rule_id,
        limit=args.limit,
    )

    if not alerts:
        print("No matching alerts found.")
        return 0

    print(
        f"{'ID':>4} {'SEV':<9} {'STATUS':<14} {'ENGINE':<12} {'RULE':<8} "
        f"{'EVTS':>4} {'ENTITY':<18} {'LAST SEEN (UTC)':<27} SUMMARY"
    )
    print("-" * 124)
    for al in alerts:
        print(
            f"{al.id or 0:>4} {al.severity.upper():<9} {al.status:<14} "
            f"{al.engine_type:<12} {al.rule_id:<8} {al.event_count:>4} "
            f"{_truncate(al.entity_value, 18):<18} {al.last_seen:<27} {_truncate(al.summary, 36)}"
        )
    print("-" * 124)
    print(f"Showing {len(alerts)} alert(s).")
    return 0


def _cmd_alert_show(args: argparse.Namespace) -> int:
    try:
        _, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    repo = AlertRepository(db)
    al = repo.get_by_id(args.alert_id)
    if al is None:
        print(f"[ERROR] Alert #{args.alert_id} not found.", file=sys.stderr)
        return 1

    evidence = repo.get_evidence_events(args.alert_id)

    print(f"Alert #{al.id} — {al.rule_id}: {al.rule_name}")
    print("=" * 96)
    print(f"Severity      : {al.severity.upper()} | Engine: {al.engine_type} | Status: {al.status}")
    print(f"Entity        : {al.entity_type} = {al.entity_value}")
    print(f"MITRE ATT&CK  : {al.mitre_tactic or '-'} / {al.mitre_technique or '-'}")
    print(f"Time Range    : {al.first_seen}  ->  {al.last_seen}")
    print(f"Evidence Count: {al.event_count} event(s)")
    print(f"Summary       : {al.summary}")
    if al.analyst_note:
        print(f"Analyst Note  : {al.analyst_note}")
    if al.details:
        print(f"Details       : {json.dumps(al.details, ensure_ascii=False)}")
    print("=" * 96)

    if not evidence:
        print("No linked evidence events.")
        return 0

    print("Evidence Timeline (chronological):")
    print(f"{'EID':>5} {'TIMESTAMP (UTC)':<27} {'SRC':<8} {'EVENT_TYPE':<22} {'USER':<12} {'SRC_IP':<15} DETAIL")
    print("-" * 112)
    for ev in evidence:
        detail = ev.command or ev.target_path or ev.audit_key or ev.outcome
        print(
            f"{ev.id or 0:>5} {ev.timestamp:<27} {ev.source:<8} "
            f"{_truncate(ev.event_type, 22):<22} {_truncate(ev.username, 12):<12} "
            f"{_truncate(ev.src_ip, 15):<15} {_truncate(detail, 32)}"
        )
        if args.raw:
            for raw_line in ev.raw_log.splitlines():
                print(f"      RAW: {raw_line}")
    return 0


def _cmd_alert_update(args: argparse.Namespace) -> int:
    try:
        _, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    repo = AlertRepository(db)
    ok = repo.update_status(args.alert_id, args.status, analyst_note=args.note)
    if not ok:
        print(f"[ERROR] Alert #{args.alert_id} not found.", file=sys.stderr)
        return 1

    print(f"Updated Alert #{args.alert_id} -> status='{args.status}'.")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    try:
        _, db = _resolve_config_and_db(args.config, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] Failed to load configuration: {exc}", file=sys.stderr)
        return 2

    db.initialize()
    ev_repo = EventRepository(db)
    al_repo = AlertRepository(db)
    cp_repo = CheckpointRepository(db)

    by_source = ev_repo.count_by_source()
    by_sev = al_repo.count_by_severity()
    by_status = al_repo.count_by_status()
    top_ips = ev_repo.top_src_ips(limit=5)
    top_users = ev_repo.top_usernames(limit=5)
    checkpoints = cp_repo.list_all()

    print("LSA Security Analytics Summary")
    print("=" * 68)
    print(f"Database         : {db.path}")
    print(f"Total Events     : {ev_repo.total_count()}")
    for src in ("ssh", "journald", "auditd"):
        print(f"  - {src:<10}   : {by_source.get(src, 0)}")

    total_alerts = sum(by_sev.values())
    print(f"\nTotal Alerts     : {total_alerts}")
    print(
        "  By Severity    : "
        + ", ".join(f"{sev}={by_sev.get(sev, 0)}" for sev in ("critical", "high", "medium", "low"))
    )
    print(
        "  By Status      : "
        + ", ".join(
            f"{st}={by_status.get(st, 0)}"
            for st in ("open", "acknowledged", "resolved", "false_positive")
        )
    )

    print("\nTop Source IPs   :")
    if top_ips:
        for ip, cnt in top_ips:
            print(f"  - {ip:<20} ({cnt} events)")
    else:
        print("  - (none)")

    print("\nTop Usernames    :")
    if top_users:
        for user, cnt in top_users:
            print(f"  - {user:<20} ({cnt} events)")
    else:
        print("  - (none)")

    print(f"\nCheckpoints      : {len(checkpoints)} active")
    for cp in checkpoints:
        pos = f"cursor={_truncate(cp.cursor, 28)}" if cp.cursor else f"inode={cp.inode}, offset={cp.byte_offset}"
        print(f"  - {cp.source_key}: {pos}")
    print("=" * 68)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check-env":
        return _cmd_check_env(args.config)
    if args.command == "init":
        return _cmd_init(args.config, args.db)
    if args.command == "ingest":
        return _cmd_ingest(args)
    if args.command == "events":
        return _cmd_events(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "alerts":
        return _cmd_alerts(args)
    if args.command == "alert":
        if args.alert_action == "show":
            return _cmd_alert_show(args)
        if args.alert_action == "update":
            return _cmd_alert_update(args)
    if args.command == "stats":
        return _cmd_stats(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
