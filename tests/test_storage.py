"""Unit tests for Phase 1 domain models and SQLite storage layer."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from lsa.cli import main
from lsa.models import Alert, Checkpoint, Event, compute_event_hash
from lsa.storage import (
    SCHEMA_VERSION,
    AlertRepository,
    CheckpointRepository,
    Database,
    EventRepository,
)


def _make_event(
    *,
    timestamp: str = "2026-12-17T08:00:00.000000Z",
    source: str = "ssh",
    category: str = "authentication",
    event_type: str = "ssh_login_failed",
    outcome: str = "failure",
    username: str | None = "alice",
    src_ip: str | None = "192.0.2.10",
    audit_key: str | None = None,
    raw_log: str = "Failed password for alice from 192.0.2.10 port 51234 ssh2",
) -> Event:
    return Event(
        timestamp=timestamp,
        source=source,
        category=category,
        event_type=event_type,
        outcome=outcome,
        severity="low",
        host="ubuntu-lab",
        username=username,
        src_ip=src_ip,
        src_port=51234 if src_ip else None,
        process_name="sshd-auth" if source == "ssh" else "auditd",
        audit_key=audit_key,
        metadata={"auth_method": "password"} if source == "ssh" else {},
        raw_log=raw_log,
    )


def _init_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "lsa_test.db")
    db.initialize()
    return db


def test_event_validation_and_deterministic_hash() -> None:
    ev1 = _make_event()
    ev2 = _make_event()
    assert ev1.event_hash == ev2.event_hash
    assert ev1.event_hash == compute_event_hash(ev1.source, ev1.timestamp, ev1.raw_log)

    with pytest.raises(ValueError, match="Invalid event source"):
        Event(
            timestamp="2026-12-17T08:00:00Z",
            source="unknown_source",
            category="auth",
            event_type="test",
            raw_log="raw",
        )

    with pytest.raises(ValueError, match="Invalid event outcome"):
        Event(
            timestamp="2026-12-17T08:00:00Z",
            source="ssh",
            category="auth",
            event_type="test",
            outcome="maybe",
            raw_log="raw",
        )


def test_database_initialize_enables_wal_and_foreign_keys_idempotently(tmp_path: Path) -> None:
    db = Database(tmp_path / "nested" / "lsa.db")
    info1 = db.initialize()
    info2 = db.initialize()

    assert info1["schema_version"] == SCHEMA_VERSION
    assert info1["journal_mode"] == "wal"
    assert info1["foreign_keys"] is True
    assert set(info1["tables"]) == {
        "alert_events",
        "alerts",
        "events",
        "ingest_checkpoints",
        "schema_meta",
    }
    assert info2["tables"] == info1["tables"]


def test_event_repo_insert_deduplication_and_queries(tmp_path: Path) -> None:
    db = _init_db(tmp_path)
    repo = EventRepository(db)

    e1 = _make_event(
        timestamp="2026-12-17T08:00:01.000000Z",
        username="alice",
        src_ip="192.0.2.10",
        raw_log="line-1",
    )
    e2 = _make_event(
        timestamp="2026-12-17T08:00:02.000000Z",
        source="auditd",
        category="file",
        event_type="file_modified",
        outcome="success",
        username="root",
        src_ip=None,
        audit_key="lsa_sudoers",
        raw_log="line-2",
    )

    id1 = repo.insert(e1)
    dup_id = repo.insert(e1)
    assert id1 is not None
    assert dup_id is None

    inserted, skipped = repo.insert_many([e1, e2])
    assert (inserted, skipped) == (1, 1)
    assert repo.total_count() == 2
    assert repo.count_by_source() == {"auditd": 1, "ssh": 1}

    fetched = repo.get_by_id(id1)
    assert fetched is not None
    assert fetched.username == "alice"
    assert fetched.metadata == {"auth_method": "password"}

    ssh_only = repo.query(source="ssh", src_ip="192.0.2.10")
    assert len(ssh_only) == 1
    assert ssh_only[0].raw_log == "line-1"

    audit_only = repo.query(audit_key="lsa_sudoers", since="2026-12-17T08:00:02.000000Z")
    assert len(audit_only) == 1
    assert audit_only[0].event_type == "file_modified"


def test_event_repo_handles_sql_injection_payload_safely(tmp_path: Path) -> None:
    db = _init_db(tmp_path)
    repo = EventRepository(db)

    malicious_username = "admin' OR '1'='1; DROP TABLE events; --"
    ev = _make_event(username=malicious_username, raw_log=f"Invalid user {malicious_username}")
    event_id = repo.insert(ev)
    assert event_id is not None

    results = repo.query(username=malicious_username)
    assert len(results) == 1
    assert results[0].username == malicious_username
    assert repo.total_count() == 1


def test_alert_repo_create_evidence_dedup_and_status_updates(tmp_path: Path) -> None:
    db = _init_db(tmp_path)
    event_repo = EventRepository(db)
    alert_repo = AlertRepository(db)

    id1 = event_repo.insert(
        _make_event(timestamp="2026-12-17T08:01:00.000000Z", raw_log="fail-1")
    )
    id2 = event_repo.insert(
        _make_event(timestamp="2026-12-17T08:01:10.000000Z", raw_log="fail-2")
    )
    id3 = event_repo.insert(
        _make_event(timestamp="2026-12-17T08:01:20.000000Z", raw_log="fail-3")
    )
    assert id1 is not None and id2 is not None and id3 is not None

    alert = Alert(
        rule_id="DET-001",
        rule_name="SSH Brute Force",
        engine_type="detection",
        severity="high",
        entity_type="ip",
        entity_value="192.0.2.10",
        mitre_tactic="TA0006",
        mitre_technique="T1110.001",
        summary="Multiple failed SSH logins from 192.0.2.10",
        details={"threshold": 5},
        fingerprint="det-001:ip:192.0.2.10:bucket1",
        first_seen="2026-12-17T08:01:00.000000Z",
        last_seen="2026-12-17T08:01:10.000000Z",
    )

    alert_id = alert_repo.create(alert, event_ids=[id1, id2, id2])
    found = alert_repo.find_open_by_fingerprint("det-001:ip:192.0.2.10:bucket1")
    assert found is not None
    assert found.id == alert_id
    assert found.event_count == 2

    updated = alert_repo.update_occurrence(
        alert_id,
        last_seen="2026-12-17T08:01:20.000000Z",
        event_ids=[id2, id3],
    )
    assert updated is True

    refreshed = alert_repo.get_by_id(alert_id)
    assert refreshed is not None
    assert refreshed.event_count == 3
    assert refreshed.last_seen == "2026-12-17T08:01:20.000000Z"

    evidence = alert_repo.get_evidence_events(alert_id)
    assert [e.id for e in evidence] == [id1, id2, id3]

    assert alert_repo.update_status(alert_id, "acknowledged", analyst_note="Investigating") is True
    assert alert_repo.find_open_by_fingerprint("det-001:ip:192.0.2.10:bucket1") is None
    assert alert_repo.count_by_severity() == {"high": 1}

    listed = alert_repo.list_alerts(status="acknowledged", severity="high")
    assert len(listed) == 1
    assert listed[0].analyst_note == "Investigating"

    with pytest.raises(ValueError, match="Invalid alert status"):
        alert_repo.update_status(alert_id, "invalid_status")


def test_alert_events_enforces_foreign_key_constraint(tmp_path: Path) -> None:
    db = _init_db(tmp_path)
    alert_repo = AlertRepository(db)

    alert = Alert(
        rule_id="DET-005",
        rule_name="Sensitive File Mod",
        engine_type="detection",
        severity="high",
        entity_type="file",
        entity_value="/etc/sudoers",
        summary="Modified /etc/sudoers",
        fingerprint="det-005:file:/etc/sudoers",
        first_seen="2026-12-17T08:00:00.000000Z",
        last_seen="2026-12-17T08:00:00.000000Z",
    )

    with pytest.raises(sqlite3.IntegrityError):
        alert_repo.create(alert, event_ids=[999999])


def test_checkpoint_repo_upsert_get_list_delete(tmp_path: Path) -> None:
    db = _init_db(tmp_path)
    repo = CheckpointRepository(db)

    assert repo.get("ssh:/var/log/auth.log") is None

    repo.upsert(Checkpoint(source_key="ssh:/var/log/auth.log", inode=101, byte_offset=2048))
    repo.upsert(Checkpoint(source_key="journald:system", cursor="s=abc;i=10"))

    cp = repo.get("ssh:/var/log/auth.log")
    assert cp is not None
    assert cp.inode == 101
    assert cp.byte_offset == 2048

    repo.upsert(Checkpoint(source_key="ssh:/var/log/auth.log", inode=202, byte_offset=128))
    cp_updated = repo.get("ssh:/var/log/auth.log")
    assert cp_updated is not None
    assert cp_updated.inode == 202
    assert cp_updated.byte_offset == 128

    all_cps = repo.list_all()
    assert [c.source_key for c in all_cps] == ["journald:system", "ssh:/var/log/auth.log"]

    assert repo.delete("journald:system") is True
    assert repo.delete("journald:system") is False


def test_cli_init_creates_database_idempotently(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_init.db"
    assert main(["init", "--db", str(db_file)]) == 0
    assert db_file.exists()
    assert main(["init", "--db", str(db_file)]) == 0
