"""Unit tests for systemd-journald JSON parser."""

from __future__ import annotations

from pathlib import Path

from lsa.parsers.journald_parser import JournaldParser


def test_excludes_ssh_identifiers_to_prevent_duplicates() -> None:
    parser = JournaldParser()
    for ident in ("sshd", "sshd-session", "sshd-auth"):
        ev = parser.parse_entry(
            {
                "__REALTIME_TIMESTAMP": "1797494520000000",
                "SYSLOG_IDENTIFIER": ident,
                "MESSAGE": "Failed password for alice from 198.51.100.25 port 54322 ssh2",
            }
        )
        assert ev is None


def test_parses_sudo_rs_exec_and_failures() -> None:
    parser = JournaldParser()

    exec_ev = parser.parse_entry(
        {
            "__CURSOR": "s=1;i=1",
            "__REALTIME_TIMESTAMP": "1797496184721345",
            "_HOSTNAME": "ubuntu-lab",
            "SYSLOG_IDENTIFIER": "sudo",
            "_PID": "27847",
            "_UID": "1000",
            "_SYSTEMD_UNIT": "user@1000.service",
            "MESSAGE": "hieu2k5cht : TTY=/dev/pts/2 ; PWD=/home/hieu2k5cht ; USER=root ; COMMAND=/usr/sbin/auditctl -l",
        }
    )
    assert exec_ev is not None
    assert exec_ev.source == "journald"
    assert exec_ev.category == "privilege"
    assert exec_ev.event_type == "sudo_exec"
    assert exec_ev.outcome == "success"
    assert exec_ev.username == "hieu2k5cht"
    assert exec_ev.target_user == "root"
    assert exec_ev.command == "/usr/sbin/auditctl -l"
    assert exec_ev.pid == 27847
    assert exec_ev.uid == 1000

    not_in_sudoers = parser.parse_entry(
        {
            "__REALTIME_TIMESTAMP": "1797496185000000",
            "SYSLOG_IDENTIFIER": "sudo",
            "MESSAGE": "bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
        }
    )
    assert not_in_sudoers is not None
    assert not_in_sudoers.event_type == "sudo_failed"
    assert not_in_sudoers.severity == "high"
    assert not_in_sudoers.username == "bob"
    assert not_in_sudoers.metadata["reason"] == "not_in_sudoers"


def test_handles_byte_array_message_and_malformed_json() -> None:
    parser = JournaldParser()
    assert parser.parse_line("{broken json") is None
    assert parser.parse_line("[]") is None

    msg_bytes = list(b"alice : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id")
    ev = parser.parse_entry(
        {
            "__REALTIME_TIMESTAMP": "1797496186000000",
            "SYSLOG_IDENTIFIER": "sudo",
            "MESSAGE": msg_bytes,
        }
    )
    assert ev is not None
    assert ev.event_type == "sudo_exec"
    assert ev.command == "/usr/bin/id"


def test_parse_journald_sample_file() -> None:
    sample_path = Path("samples/journald_sample.jsonl")
    parser = JournaldParser()
    events = parser.parse_lines(sample_path.read_text(encoding="utf-8").splitlines())

    # 9 lines in sample: 1 sshd-auth excluded, 1 NetworkManager ignored -> 7 security events
    assert [e.event_type for e in events] == [
        "sudo_failed",
        "sudo_failed",
        "sudo_exec",
        "su_failed",
        "user_created",
        "user_group_modified",
        "service_stopped",
    ]
    assert events[-1].severity == "high"
    assert events[-1].target_path == "auditd.service"
    assert events[-2].severity == "high"
    assert events[-2].metadata["group"] == "sudo"
