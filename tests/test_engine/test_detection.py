"""Unit and integration tests for Phase 4 YAML Rule Loader and Detection Engine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from lsa.cli import main
from lsa.collectors import IngestionService
from lsa.config import AppConfig, DatabaseConfig
from lsa.engine import (
    DetectionEngine,
    RuleValidationError,
    load_detection_rules,
)
from lsa.models import Event
from lsa.parsers.time_utils import format_utc_iso
from lsa.storage import Database, EventRepository


def _ts(base: datetime, offset_sec: int) -> str:
    return format_utc_iso(base + timedelta(seconds=offset_sec))


def _ssh_fail(
    base: datetime,
    offset_sec: int,
    *,
    ip: str = "198.51.100.10",
    user: str = "alice",
    event_id: int = 1,
) -> Event:
    return Event(
        id=event_id,
        timestamp=_ts(base, offset_sec),
        source="ssh",
        category="authentication",
        event_type="ssh_login_failed",
        outcome="failure",
        severity="low",
        host="ubuntu-lab",
        username=user,
        src_ip=ip,
        src_port=50000 + event_id,
        process_name="sshd-auth",
        raw_log=f"Failed password for {user} from {ip} port {50000 + event_id} ssh2",
    )


def test_load_all_seven_default_detection_rules() -> None:
    rules = load_detection_rules(Path("rules/detection"))
    rule_ids = sorted(r.id for r in rules)
    assert rule_ids == [
        "DET-001",
        "DET-002",
        "DET-003",
        "DET-004",
        "DET-005",
        "DET-006",
        "DET-007",
    ]


def test_rule_loader_rejects_invalid_and_duplicate_rules(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad_rules"
    bad_dir.mkdir()
    (bad_dir / "broken.yaml").write_text(
        """
id: DET-BAD
name: Missing threshold
severity: high
type: threshold
match:
  source: ssh
entity_type: ip
entity_field: src_ip
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(RuleValidationError, match="threshold"):
        load_detection_rules(bad_dir)

    dup_dir = tmp_path / "dup_rules"
    dup_dir.mkdir()
    valid_rule = """
id: DET-DUP
name: Test Rule
severity: low
type: single
match:
  source: ssh
entity_type: ip
entity_field: src_ip
""".strip()
    (dup_dir / "a.yaml").write_text(valid_rule, encoding="utf-8")
    (dup_dir / "b.yaml").write_text(valid_rule, encoding="utf-8")
    with pytest.raises(RuleValidationError, match="duplicate"):
        load_detection_rules(dup_dir)


def test_det001_ssh_bruteforce_tp_tn_and_sliding_window() -> None:
    rules = [r for r in load_detection_rules("rules/detection") if r.id == "DET-001"]
    engine = DetectionEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    # True Negative 1: 4 attempts (< threshold 5)
    below = [_ssh_fail(base, i * 10, event_id=i + 1) for i in range(4)]
    assert engine.evaluate(below) == []

    # True Negative 2: 6 attempts spaced 35s apart (max 4 within any 120s window)
    slow_low = [_ssh_fail(base, i * 35, event_id=i + 1) for i in range(6)]
    assert engine.evaluate(slow_low) == []

    # True Positive: 6 rapid attempts within 25s -> consolidated into 1 burst finding
    burst = [_ssh_fail(base, i * 5, event_id=i + 1) for i in range(6)]
    findings = engine.evaluate(burst)
    assert len(findings) == 1
    assert findings[0].rule_id == "DET-001"
    assert findings[0].entity_value == "198.51.100.10"
    assert len(findings[0].event_ids) == 6
    assert findings[0].mitre_technique == "T1110.001"

    # Two separate bursts 1 hour apart -> 2 distinct findings
    two_bursts = burst + [_ssh_fail(base, 3600 + i * 5, event_id=100 + i) for i in range(5)]
    findings_two = engine.evaluate(two_bursts)
    assert len(findings_two) == 2


def test_det002_password_spray_distinct_usernames_only() -> None:
    rules = [r for r in load_detection_rules("rules/detection") if r.id == "DET-002"]
    engine = DetectionEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    # True Negative: 6 failures against the SAME username -> only 1 distinct user (< 4)
    same_user = [_ssh_fail(base, i * 5, user="alice", event_id=i + 1) for i in range(6)]
    assert engine.evaluate(same_user) == []

    # True Positive: 4 distinct usernames from same IP within 60s
    users = ["admin", "root", "ubuntu", "deploy"]
    spray = [_ssh_fail(base, i * 15, user=u, event_id=i + 1) for i, u in enumerate(users)]
    findings = engine.evaluate(spray)
    assert len(findings) == 1
    assert findings[0].rule_id == "DET-002"
    assert findings[0].details["distinct_count"] == 4
    assert findings[0].details["distinct_values"] == ["admin", "deploy", "root", "ubuntu"]


def test_det003_ssh_root_login_tp_and_tn() -> None:
    rules = [r for r in load_detection_rules("rules/detection") if r.id == "DET-003"]
    engine = DetectionEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    normal_user = Event(
        id=1,
        timestamp=_ts(base, 0),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        username="alice",
        src_ip="203.0.113.5",
        raw_log="Accepted publickey for alice from 203.0.113.5 port 40000 ssh2",
    )
    root_login = Event(
        id=2,
        timestamp=_ts(base, 10),
        source="ssh",
        category="authentication",
        event_type="ssh_login_success",
        outcome="success",
        severity="medium",
        username="root",
        src_ip="203.0.113.9",
        raw_log="Accepted publickey for root from 203.0.113.9 port 44100 ssh2",
    )

    findings = engine.evaluate([normal_user, root_login])
    assert len(findings) == 1
    assert findings[0].rule_id == "DET-003"
    assert findings[0].entity_value == "203.0.113.9"
    assert findings[0].event_ids == (2,)


def test_det004_sudo_failures_threshold() -> None:
    rules = [r for r in load_detection_rules("rules/detection") if r.id == "DET-004"]
    engine = DetectionEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        Event(
            id=i + 1,
            timestamp=_ts(base, i * 20),
            source="journald",
            category="privilege",
            event_type="sudo_failed",
            outcome="failure",
            severity="medium",
            username="bob",
            raw_log=f"sudo failed #{i + 1}",
        )
        for i in range(3)
    ]

    assert engine.evaluate(events[:2]) == []
    findings = engine.evaluate(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "DET-004"
    assert findings[0].entity_value == "bob"
    assert findings[0].event_ids == (1, 2, 3)


def test_det005_det006_and_det007_with_exclusions_and_dedup() -> None:
    rules = [
        r
        for r in load_detection_rules("rules/detection")
        if r.id in {"DET-005", "DET-006", "DET-007"}
    ]
    engine = DetectionEngine(rules)
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        # DET-005 TP: /etc/sudoers modified
        Event(
            id=1,
            timestamp=_ts(base, 0),
            source="auditd",
            category="file",
            event_type="file_modified",
            outcome="success",
            severity="high",
            username="alice",
            target_path="/etc/sudoers",
            audit_key="lsa_sudoers",
            command="/usr/sbin/visudo",
            raw_log="audit sudoers mod",
        ),
        # DET-006 TP: user created
        Event(
            id=2,
            timestamp=_ts(base, 5),
            source="journald",
            category="account",
            event_type="user_created",
            outcome="success",
            severity="medium",
            target_user="backdoor",
            raw_log="new user: name=backdoor",
        ),
        # DET-007 EXCLUDED (TN): boot-time op=set with unset auid
        Event(
            id=3,
            timestamp=_ts(base, 6),
            source="auditd",
            category="system",
            event_type="audit_config_change",
            outcome="success",
            severity="high",
            auid=None,
            metadata={"op": "set"},
            command="/sbin/auditctl -R /etc/audit/audit.rules",
            raw_log="boot auditctl set",
        ),
        # DET-007 EXCLUDED (TN): stopping ssh.service (not auditd/rsyslog)
        Event(
            id=4,
            timestamp=_ts(base, 7),
            source="journald",
            category="service",
            event_type="service_stopped",
            outcome="success",
            target_path="ssh.service",
            raw_log="Stopped ssh.service",
        ),
        # DET-007 TP (2 near-simultaneous auditd.service stops -> consolidated into 1 finding)
        Event(
            id=5,
            timestamp=_ts(base, 10),
            source="journald",
            category="service",
            event_type="service_stopped",
            outcome="success",
            severity="high",
            target_path="auditd.service",
            raw_log="Stopped auditd.service",
        ),
        Event(
            id=6,
            timestamp=_ts(base, 11),
            source="journald",
            category="service",
            event_type="service_stopped",
            outcome="success",
            severity="high",
            target_path="auditd.service",
            raw_log="auditd.service: Deactivated successfully",
        ),
        # DET-007 TP: interactive auditctl -D (op=remove_all)
        Event(
            id=7,
            timestamp=_ts(base, 12),
            source="auditd",
            category="system",
            event_type="audit_config_change",
            outcome="success",
            severity="high",
            username="alice",
            auid=1000,
            command="auditctl -D",
            metadata={"op": "remove_all"},
            raw_log="auditctl -D",
        ),
    ]

    findings = engine.evaluate(events)
    by_rule: dict[str, list] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    assert len(by_rule["DET-005"]) == 1
    assert by_rule["DET-005"][0].entity_value == "/etc/sudoers"

    assert len(by_rule["DET-006"]) == 1
    assert by_rule["DET-006"][0].entity_value == "backdoor"

    # Exactly 2 DET-007 findings: consolidated auditd.service stop (ids 5,6) + auditctl -D (id 7)
    assert len(by_rule["DET-007"]) == 2
    stop_finding = next(f for f in by_rule["DET-007"] if f.entity_value == "auditd.service")
    assert stop_finding.event_ids == (5, 6)
    flush_finding = next(f for f in by_rule["DET-007"] if 7 in f.event_ids)
    assert flush_finding.severity == "critical"


def test_integration_detection_on_ingested_sample_files(tmp_path: Path) -> None:
    db = Database(tmp_path / "phase4_int.db")
    db.initialize()
    config = AppConfig(database=DatabaseConfig(path=db.path))
    service = IngestionService(config, db)

    service.ingest_file("ssh", Path("samples/ssh_sample.log"))
    service.ingest_file("journald", Path("samples/journald_sample.jsonl"))
    service.ingest_file("auditd", Path("samples/auditd_sample.log"))

    all_events = EventRepository(db).query(limit=500, ascending=True)
    rules = load_detection_rules(Path("rules/detection"))
    findings = DetectionEngine(rules).evaluate(all_events)

    triggered_ids = {f.rule_id for f in findings}
    # Sample files contain: SSH brute-force (DET-001), root login (DET-003),
    # /etc/sudoers mod (DET-005), account manipulation (DET-006), audit tampering (DET-007)
    assert {"DET-001", "DET-003", "DET-005", "DET-006", "DET-007"}.issubset(triggered_ids)
    # Sample files only have 2 sudo_failed events (< threshold 3) -> DET-004 must NOT fire
    assert "DET-004" not in triggered_ids


def test_cli_rules_lists_validated_detection_rules(capsys) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "DET-001" in out
    assert "DET-007" in out
    assert "7 detection rule(s)" in out
