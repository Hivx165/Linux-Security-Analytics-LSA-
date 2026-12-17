"""Unit and integration tests for Phase 3 stateful collectors and CLI ingest/events."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from lsa.cli import main
from lsa.collectors import (
    IngestionService,
    JournaldCollector,
    read_incremental_lines,
)
from lsa.config import (
    AppConfig,
    AuditdSourceConfig,
    DatabaseConfig,
    JournaldSourceConfig,
    SourcesConfig,
    SSHSourceConfig,
)
from lsa.models import Checkpoint
from lsa.storage import CheckpointRepository, Database, EventRepository


def test_file_tailer_incremental_and_partial_line_safety(tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    # First write has 1 complete line and 1 partial line (no trailing newline yet)
    log_file.write_bytes(b"line-1\npartial-start")

    batch1 = read_incremental_lines(log_file, checkpoint=None, include_partial_eof=False)
    assert batch1.lines == ["line-1\n"]
    assert batch1.rotated is False
    assert batch1.new_offset == len(b"line-1\n")

    # Append remainder of line 2 + line 3
    with log_file.open("ab") as fh:
        fh.write(b"-end\nline-3\n")

    cp1 = Checkpoint(source_key="test", inode=batch1.inode, byte_offset=batch1.new_offset)
    batch2 = read_incremental_lines(log_file, checkpoint=cp1, include_partial_eof=False)
    assert batch2.lines == ["partial-start-end\n", "line-3\n"]
    assert batch2.rotated is False

    # Reading again with no new data yields empty batch
    cp2 = Checkpoint(source_key="test", inode=batch2.inode, byte_offset=batch2.new_offset)
    batch3 = read_incremental_lines(log_file, checkpoint=cp2, include_partial_eof=False)
    assert batch3.lines == []


def test_file_tailer_detects_logrotate_and_truncation(tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    log_file.write_text("old-line-1\nold-line-2\n", encoding="utf-8")

    b1 = read_incremental_lines(log_file)
    cp = Checkpoint(source_key="test", inode=b1.inode, byte_offset=b1.new_offset)

    # Simulate logrotate: rename old file and create a new file (new inode)
    log_file.rename(tmp_path / "auth.log.1")
    log_file.write_text("new-rotated-line\n", encoding="utf-8")

    b2 = read_incremental_lines(log_file, checkpoint=cp)
    assert b2.rotated is True
    assert b2.lines == ["new-rotated-line\n"]

    # Simulate copytruncate (same inode, smaller size)
    cp_after = Checkpoint(source_key="test", inode=b2.inode, byte_offset=b2.new_offset)
    log_file.write_text("short\n", encoding="utf-8")
    b3 = read_incremental_lines(log_file, checkpoint=cp_after)
    assert b3.rotated is True
    assert b3.lines == ["short\n"]


def test_journald_collector_advances_cursor_even_on_filtered_noise() -> None:
    collector = JournaldCollector(JournaldSourceConfig())
    assert collector.build_command(None, max_entries=100) == [
        "journalctl",
        "-o",
        "json",
        "--no-pager",
        "-n",
        "100",
    ]
    assert collector.build_command(
        Checkpoint(source_key="journald:system", cursor="s=1;i=5")
    ) == ["journalctl", "-o", "json", "--no-pager", "--after-cursor=s=1;i=5"]

    entries = [
        {
            "__CURSOR": "s=1;i=10",
            "__REALTIME_TIMESTAMP": "1797496184721345",
            "_HOSTNAME": "ubuntu-lab",
            "SYSLOG_IDENTIFIER": "sudo",
            "MESSAGE": "alice : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id",
        },
        {
            "__CURSOR": "s=1;i=11",
            "__REALTIME_TIMESTAMP": "1797496185000000",
            "_HOSTNAME": "ubuntu-lab",
            "SYSLOG_IDENTIFIER": "NetworkManager",
            "MESSAGE": "routine dhcp renewal",
        },
    ]
    stdout = "\n".join(json.dumps(e) for e in entries) + "\n"
    fake_proc = subprocess.CompletedProcess(
        args=["journalctl"], returncode=0, stdout=stdout, stderr=""
    )

    with patch("lsa.collectors.journald_collector.subprocess.run", return_value=fake_proc):
        result = collector.collect_live(checkpoint=None)

    assert result.lines_read == 2
    assert len(result.events) == 1
    assert result.events[0].event_type == "sudo_exec"
    # Cursor must advance to the very last entry inspected (i=11), not stop at i=10
    assert result.new_checkpoint is not None
    assert result.new_checkpoint.cursor == "s=1;i=11"


def test_ingestion_service_live_and_offline_idempotency(tmp_path: Path) -> None:
    ssh_log = tmp_path / "auth.log"
    ssh_log.write_text(
        "2026-12-17T15:01:05.200000+07:00 ubuntu-lab sshd-auth[2011]: "
        "Failed password for alice from 198.51.100.25 port 54322 ssh2\n",
        encoding="utf-8",
    )

    db = Database(tmp_path / "lsa.db")
    db.initialize()
    config = AppConfig(
        database=DatabaseConfig(path=db.path),
        sources=SourcesConfig(
            ssh=SSHSourceConfig(enabled=True, path=ssh_log),
            journald=JournaldSourceConfig(enabled=False),
            auditd=AuditdSourceConfig(enabled=True, path=tmp_path / "missing_audit.log"),
        ),
    )

    service = IngestionService(config, db)

    # First live run: ssh succeeds, missing auditd reports isolated error without crashing ssh
    stats1 = service.ingest_live()
    by_src = {st.source: st for st in stats1}
    assert by_src["ssh"].events_inserted == 1
    assert by_src["ssh"].error is None
    assert by_src["auditd"].error is not None

    # Second live run with no new SSH lines reads 0 lines because checkpoint advanced
    stats2 = service.ingest_live(sources=["ssh"])
    assert stats2[0].lines_read == 0
    assert stats2[0].events_inserted == 0

    cp = CheckpointRepository(db).get(f"ssh:{ssh_log}")
    assert cp is not None and cp.byte_offset == ssh_log.stat().st_size

    # Offline file ingestion is idempotent (event_hash deduplicates both across modes and on replay)
    off1 = service.ingest_file("ssh", Path("samples/ssh_sample.log"))
    off2 = service.ingest_file("ssh", Path("samples/ssh_sample.log"))
    assert off1.events_parsed == 11
    assert off1.events_inserted == 10
    assert off1.events_skipped == 1
    assert off2.events_inserted == 0
    assert off2.events_skipped == 11


def test_cli_ingest_samples_and_query_events(tmp_path: Path, capsys) -> None:
    db_file = tmp_path / "cli_phase3.db"

    # --file without specific --source must fail with exit code 2
    assert main(["ingest", "--db", str(db_file), "--file", "samples/ssh_sample.log"]) == 2

    assert main(["ingest", "--db", str(db_file), "--source", "ssh", "--file", "samples/ssh_sample.log"]) == 0
    assert main(["ingest", "--db", str(db_file), "--source", "journald", "--file", "samples/journald_sample.jsonl"]) == 0
    assert main(["ingest", "--db", str(db_file), "--source", "auditd", "--file", "samples/auditd_sample.log"]) == 0

    repo = EventRepository(Database(db_file))
    assert repo.count_by_source() == {"auditd": 5, "journald": 7, "ssh": 11}

    capsys.readouterr()
    assert main(["events", "--db", str(db_file), "--source", "auditd", "--raw", "--limit", "5"]) == 0
    out = capsys.readouterr().out
    assert "file_modified" in out
    assert "RAW:" in out
    assert "Showing 5 event(s) (total in DB: 23)." in out
