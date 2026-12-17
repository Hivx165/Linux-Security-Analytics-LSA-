"""Command-line interface entry point for Linux Security Analytics (LSA)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
import sys
import time

from lsa import __version__
from lsa.collectors import IngestionService
from lsa.config import AppConfig, load_config
from lsa.engine import RuleValidationError, load_detection_rules
from lsa.env_check import run_environment_checks
from lsa.storage import Database, EventRepository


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
    init_parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to YAML configuration file (defaults to config/lsa.yaml if present).",
    )
    init_parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Override database path from configuration.",
    )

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
        help="Validate and list configured YAML detection rules.",
    )
    rules_parser.add_argument("--config", type=Path, default=None, help="YAML config path.")
    rules_parser.add_argument(
        "--all",
        dest="include_disabled",
        action="store_true",
        help="Include disabled rules in output.",
    )

    return parser


def _resolve_config_and_db(
    config_path: Path | None,
    db_override: Path | None,
) -> tuple[AppConfig, Database]:
    config = load_config(config_path)
    db_path = db_override if db_override is not None else config.database.path
    return config, Database(db_path)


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


def _truncate(text: str | None, max_len: int) -> str:
    if not text:
        return "-"
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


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
    print(f"Loaded {len(det_rules)} detection rule(s) from {config.rules.detection_dir}.")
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

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
