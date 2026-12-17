"""Unit and integration tests for Phase 5 Correlation Engine, AlertManager, and CLI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from lsa.cli import main
from lsa.collectors import IngestionService
from lsa.config import AppConfig, DatabaseConfig
from lsa.engine import (
    AnalysisService,
    CorrelationEngine,
    RuleValidationError,
    load_correlation_rules,
)
from lsa.models import Event
from lsa.parsers.time_utils import format_utc_iso
from lsa.storage import AlertRepository, Database


def _ts(base: datetime, offset_sec: int) -> str:
    return format_utc_iso(base + timedelta(seconds=offset_sec))


def test_load_default_correlation_rules_and_reject_invalid(tmp_path: Path) -> None:
    rules = load_correlation_rules(Path("rules/correlation"))
    assert [r.id for r in rules] == ["COR-001", "COR-002", "COR-003"]

    bad_dir = tmp_path / "bad_cor"
    bad_dir.mkdir()
    (bad_dir / "one_step.yaml").write_text(
        """
id: COR-BAD
name: Only one step
severity: high
join_field: src_ip
entity_type: ip
window_seconds: 60
steps:
  - name: only_step
    match:
      source: ssh
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(RuleValidationError, match="at least 2"):
        load_correlation_rules(bad_dir)


def test_cor001_bruteforce_then_success_tp_and_tn() -> None:
    rules = [r for r in load_correlation_rules("rules/correlation") if r.id == "COR-001"]
    engine = CorrelationEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    fails = [
        Event(
            id=i + 1,
            timestamp=_ts(base, i * 5),
            source="ssh",
            category="authentication",
            event_type="ssh_login_failed",
            outcome="failure",
            username="alice",
            src_ip="198.51.100.25",
            raw_log=f"fail-{i + 1}",
        )
        for i in range(5)
    ]
    success_same_ip = Event(
        id=10,
        timestamp=_ts(base, 40),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="198.51.100.25",
        raw_log="success-same",
    )
    success_diff_ip = Event(
        id=11,
        timestamp=_ts(base, 40),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="203.0.113.99",
        raw_log="success-diff",
    )
    success_too_late = Event(
        id=12,
        timestamp=_ts(base, 700),  # > 600s window
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="198.51.100.25",
        raw_log="success-late",
    )
    success_before_fails = Event(
        id=13,
        timestamp=_ts(base, -10),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="198.51.100.25",
        raw_log="success-early",
    )

    # True Negatives
    assert engine.evaluate(fails[:4] + [success_same_ip]) == []
    assert engine.evaluate(fails + [success_diff_ip]) == []
    assert engine.evaluate(fails + [success_too_late]) == []
    assert engine.evaluate([success_before_fails] + fails) == []

    # True Positive
    findings = engine.evaluate(fails + [success_same_ip])
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "COR-001"
    assert f.engine_type == "correlation"
    assert f.severity == "critical"
    assert f.entity_value == "198.51.100.25"
    assert f.event_ids == (1, 2, 3, 4, 5, 10)


def test_cor002_and_cor003_cross_source_chains() -> None:
    rules = [
        r
        for r in load_correlation_rules("rules/correlation")
        if r.id in {"COR-002", "COR-003"}
    ]
    engine = CorrelationEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    ssh_ok = Event(
        id=1,
        timestamp=_ts(base, 0),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="198.51.100.25",
        raw_log="ssh accepted alice",
    )
    sudo_ok = Event(
        id=2,
        timestamp=_ts(base, 30),
        source="journald",
        category="privilege",
        event_type="sudo_exec",
        outcome="success",
        username="alice",
        target_user="root",
        command="/usr/sbin/visudo",
        raw_log="sudo exec alice",
    )
    cron_mod = Event(
        id=3,
        timestamp=_ts(base, 60),
        source="auditd",
        category="file",
        event_type="file_modified",
        outcome="success",
        username="alice",
        auid=1000,
        target_path="/etc/crontab",
        audit_key="lsa_cron",
        raw_log="audit cron mod alice",
    )
    other_user_cron = Event(
        id=4,
        timestamp=_ts(base, 65),
        source="auditd",
        category="file",
        event_type="file_modified",
        outcome="success",
        username="bob",
        auid=1001,
        target_path="/etc/crontab",
        audit_key="lsa_cron",
        raw_log="audit cron mod bob",
    )

    findings = engine.evaluate([ssh_ok, sudo_ok, cron_mod, other_user_cron])
    by_id = {f.rule_id: f for f in findings}

    assert "COR-002" in by_id
    assert by_id["COR-002"].entity_value == "alice"
    assert by_id["COR-002"].details["sources"] == ["journald", "ssh"]

    assert "COR-003" in by_id
    assert by_id["COR-003"].entity_value == "alice"
    assert by_id["COR-003"].event_ids == (2, 3)
    assert by_id["COR-003"].details["sources"] == ["auditd", "journald"]


def test_full_end_to_end_samples_dedup_and_cli_triage(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "e2e_phase5.db"
    db = Database(db_path)
    db.initialize()
    config = AppConfig(database=DatabaseConfig(path=db_path))

    # 1. Ingest all 3 anonymized sample files
    ingest = IngestionService(config, db)
    ingest.ingest_file("ssh", Path("samples/ssh_sample.log"))
    ingest.ingest_file("journald", Path("samples/journald_sample.jsonl"))
    ingest.ingest_file("auditd", Path("samples/auditd_sample.log"))

    # 2. First analysis run creates alerts across BOTH Detection & Correlation engines
    analysis = AnalysisService(config, db)
    res1 = analysis.analyze()
    assert res1.events_scanned == 23
    assert res1.detection_rules_loaded == 7
    assert res1.correlation_rules_loaded == 3
    assert res1.alerts_created > 0
    assert res1.alerts_updated == 0
    assert res1.alerts_unchanged == 0
    assert res1.elapsed_ms >= 0.0

    alert_repo = AlertRepository(db)
    all_alerts = alert_repo.list_alerts(limit=100)
    rule_ids = {al.rule_id for al in all_alerts}
    assert {"DET-001", "DET-003", "DET-005", "DET-006", "DET-007"}.issubset(rule_ids)
    assert {"COR-001", "COR-002", "COR-003"}.issubset(rule_ids)

    # 3. Second analysis run with no new events creates ZERO duplicates
    res2 = analysis.analyze()
    assert res2.alerts_created == 0
    assert res2.alerts_updated == 0
    assert res2.alerts_unchanged == res1.alerts_created
    assert len(alert_repo.list_alerts(limit=100)) == len(all_alerts)

    # 4. Verify CLI commands: rules, alerts, alert show --raw, alert update, stats, analyze
    cor1 = next(al for al in all_alerts if al.rule_id == "COR-001")
    assert cor1.id is not None

    capsys.readouterr()
    assert main(["rules"]) == 0
    rules_out = capsys.readouterr().out
    assert "COR-001" in rules_out and "COR-003" in rules_out

    assert main(["alerts", "--db", str(db_path), "--engine", "correlation"]) == 0
    alerts_out = capsys.readouterr().out
    assert "COR-001" in alerts_out and "COR-002" in alerts_out and "COR-003" in alerts_out

    assert main(["alert", "show", str(cor1.id), "--db", str(db_path), "--raw"]) == 0
    show_out = capsys.readouterr().out
    assert "Evidence Timeline" in show_out
    assert "198.51.100.25" in show_out
    assert "RAW:" in show_out

    assert (
        main(
            [
                "alert",
                "update",
                str(cor1.id),
                "--db",
                str(db_path),
                "--status",
                "acknowledged",
                "--note",
                "Confirmed lab simulation",
            ]
        )
        == 0
    )
    updated = alert_repo.get_by_id(cor1.id)
    assert updated is not None
    assert updated.status == "acknowledged"
    assert updated.analyst_note == "Confirmed lab simulation"

    capsys.readouterr()
    assert main(["stats", "--db", str(db_path)]) == 0
    stats_out = capsys.readouterr().out
    assert "Total Events     : 23" in stats_out
    assert "198.51.100.25" in stats_out
    assert "acknowledged=1" in stats_out
