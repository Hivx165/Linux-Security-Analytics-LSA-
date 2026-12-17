"""Unit tests for OpenSSH log parser (including Ubuntu 26.04 OpenSSH 10.x formats)."""

from __future__ import annotations

from datetime import timezone
from pathlib import Path

from lsa.parsers.ssh_parser import SSHParser


def test_parse_openssh10_rfc3339_failed_and_accepted() -> None:
    parser = SSHParser()

    failed = parser.parse_line(
        "2026-12-17T15:01:05.200000+07:00 ubuntu-lab sshd-auth[2011]: "
        "Failed password for invalid user admin from 198.51.100.25 port 54322 ssh2"
    )
    assert failed is not None
    assert failed.timestamp == "2026-12-17T08:01:05.200000Z"
    assert failed.source == "ssh"
    assert failed.event_type == "ssh_login_failed"
    assert failed.outcome == "failure"
    assert failed.username == "admin"
    assert failed.src_ip == "198.51.100.25"
    assert failed.src_port == 54322
    assert failed.process_name == "sshd-auth"
    assert failed.pid == 2011
    assert failed.metadata == {"auth_method": "password", "invalid_user": True}

    accepted_root = parser.parse_line(
        "2026-12-17T15:02:00.000000+07:00 ubuntu-lab sshd-session[2020]: "
        "Accepted publickey for root from 203.0.113.9 port 44100 ssh2: ED25519 SHA256:abc"
    )
    assert accepted_root is not None
    assert accepted_root.event_type == "ssh_login_success"
    assert accepted_root.outcome == "success"
    assert accepted_root.severity == "medium"
    assert accepted_root.username == "root"
    assert accepted_root.process_name == "sshd-session"
    assert accepted_root.metadata["auth_method"] == "publickey"


def test_parse_classic_syslog_and_ipv6() -> None:
    parser = SSHParser(default_year=2026, local_tz=timezone.utc)
    ev = parser.parse_line(
        "Dec 17 08:05:00 ubuntu-lab sshd[2100]: Failed publickey for bob from 2001:db8::10 port 50123 ssh2"
    )
    assert ev is not None
    assert ev.timestamp == "2026-12-17T08:05:00.000000Z"
    assert ev.src_ip == "2001:db8::10"
    assert ev.username == "bob"
    assert ev.metadata["auth_method"] == "publickey"


def test_ignores_non_ssh_and_noisy_lines_and_handles_nul_bytes() -> None:
    parser = SSHParser()
    assert parser.parse_line("") is None
    assert parser.parse_line("corrupt line without header") is None
    assert (
        parser.parse_line(
            "2026-12-17T15:02:12.000000+07:00 ubuntu-lab CRON[2099]: session opened"
        )
        is None
    )
    assert (
        parser.parse_line(
            "2026-12-17T08:00:01.100000+00:00 ubuntu-lab sshd[1001]: Server listening on 0.0.0.0 port 22."
        )
        is None
    )
    # Must not double-count PAM auth failure alongside OpenSSH Failed password
    assert (
        parser.parse_line(
            "2026-12-17T15:01:05.100000+07:00 ubuntu-lab sshd-auth[2011]: "
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=198.51.100.25 user=alice"
        )
        is None
    )

    with_nul = (
        "\x002026-12-17T15:01:05.200000+07:00 ubuntu-lab sshd-auth[2011]: "
        "Invalid user guest from 192.0.2.5 port 40000"
    )
    ev = parser.parse_line(with_nul)
    assert ev is not None
    assert ev.event_type == "ssh_invalid_user"
    assert ev.username == "guest"


def test_parse_ssh_sample_file() -> None:
    sample_path = Path("samples/ssh_sample.log")
    parser = SSHParser(default_year=2026, local_tz=timezone.utc)
    events = parser.parse_lines(sample_path.read_text(encoding="utf-8").splitlines())

    types = [e.event_type for e in events]
    assert types.count("ssh_login_failed") == 6
    assert types.count("ssh_login_success") == 2
    assert types.count("ssh_invalid_user") == 1
    assert types.count("ssh_max_auth_exceeded") == 1
    assert types.count("ssh_preauth_disconnect") == 1
    assert len(events) == 11
