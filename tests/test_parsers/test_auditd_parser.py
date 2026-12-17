"""Unit tests for Linux Auditd multi-line parser and hex decoder."""

from __future__ import annotations

from pathlib import Path

from lsa.parsers.auditd_parser import AuditdParser, decode_audit_hex, parse_audit_kv


def test_decode_audit_hex_decodes_unquoted_and_preserves_quoted() -> None:
    # "/sbin/auditctl\x00-R\x00/etc/audit/audit.rules"
    hex_cmd = "2F7362696E2F617564697463746C002D52002F6574632F61756469742F61756469742E72756C6573"
    assert decode_audit_hex(hex_cmd, was_quoted=False) == "/sbin/auditctl -R /etc/audit/audit.rules"
    # Quoted literal strings must never be hex-decoded
    assert decode_audit_hex("CAFE", was_quoted=True) == "CAFE"
    # Odd-length or non-hex values are preserved
    assert decode_audit_hex("abc", was_quoted=False) == "abc"


def test_parse_audit_kv_preserves_case_for_enriched_format() -> None:
    body = 'uid=0 auid=1000 key="lsa_priv_exec" AUID="alice" UID="root" EUID="root"'
    fields, quoted = parse_audit_kv(body)
    assert fields["uid"] == "0"
    assert fields["UID"] == "root"
    assert fields["auid"] == "1000"
    assert fields["AUID"] == "alice"
    assert "key" in quoted
    assert "uid" not in quoted


def test_handles_enriched_ascii_gs_delimiter() -> None:
    parser = AuditdParser(default_host="ubuntu-lab")
    line = (
        'type=SYSCALL msg=audit(1797496319.847:589): arch=c000003e syscall=59 success=yes '
        'ppid=29546 pid=29555 auid=1000 uid=0 euid=0 comm="fuser" exe="/usr/bin/fuser" '
        'key="lsa_priv_exec"\x1dARCH=x86_64 SYSCALL=execve AUID="alice" UID="root" EUID="root"'
    )
    events = parser.parse_lines([line])
    assert len(events) == 1
    ev = events[0]
    assert ev.username == "alice"
    assert ev.target_user == "root"
    assert ev.metadata["syscall"] == "execve"


def test_groups_multiline_records_and_resolves_relative_paths() -> None:
    parser = AuditdParser(default_host="ubuntu-lab")
    lines = [
        'type=SYSCALL msg=audit(1797494555.120:900): arch=c000003e syscall=257 success=yes ppid=100 pid=200 auid=1000 uid=0 euid=0 comm="vi" exe="/usr/bin/vi" key="lsa_identity" SYSCALL=openat AUID="alice" UID="root" EUID="root"',
        'type=CWD msg=audit(1797494555.120:900): cwd="/etc"',
        'type=PATH msg=audit(1797494555.120:900): item=0 name="passwd" nametype=NORMAL',
        "type=EOE msg=audit(1797494555.120:900):",
    ]
    events = parser.parse_lines(lines)
    assert len(events) == 1
    ev = events[0]
    assert ev.category == "file"
    assert ev.event_type == "file_modified"
    assert ev.severity == "high"
    assert ev.username == "alice"
    assert ev.target_user == "root"
    assert ev.auid == 1000
    assert ev.uid == 0
    assert ev.target_path == "/etc/passwd"
    assert ev.audit_key == "lsa_identity"
    assert "\n" in ev.raw_log


def test_ignores_boot_add_rule_and_unkeyed_noise() -> None:
    parser = AuditdParser(default_host="ubuntu-lab")
    lines = [
        'type=CONFIG_CHANGE msg=audit(1797496184.759:557): auid=4294967295 op=add_rule key="lsa_account_mgmt" res=1 AUID="unset"',
        'type=USER_ACCT msg=audit(1797496183.448:298): pid=27220 uid=1000 auid=1000 msg=\'op=PAM:accounting acct="alice" res=success\'',
        'type=SYSCALL msg=audit(1797496183.500:299): syscall=59 success=yes pid=27221 uid=0 auid=4294967295 key=(null)',
    ]
    assert parser.parse_lines(lines) == []


def test_parse_auditd_sample_file() -> None:
    sample_path = Path("samples/auditd_sample.log")
    parser = AuditdParser(default_host="ubuntu-lab")
    events = parser.parse_lines(sample_path.read_text(encoding="utf-8").splitlines())

    assert len(events) == 5

    sudoers_mod, useradd_ev, priv_exec, cfg_change, daemon_end = events

    assert sudoers_mod.event_type == "file_modified"
    assert sudoers_mod.target_path == "/etc/sudoers"
    assert sudoers_mod.command == "/usr/sbin/visudo"
    assert sudoers_mod.username == "alice"
    assert sudoers_mod.audit_key == "lsa_sudoers"

    assert useradd_ev.event_type == "account_cmd_exec"
    assert useradd_ev.command == "useradd -m -s /bin/bash backdoor"
    assert useradd_ev.audit_key == "lsa_account_mgmt"

    assert priv_exec.event_type == "privileged_exec"
    assert priv_exec.command == "cat /etc/shadow"
    assert priv_exec.audit_key == "lsa_priv_exec"

    assert cfg_change.event_type == "audit_config_change"
    assert cfg_change.severity == "high"
    assert cfg_change.command == "auditctl -D"
    assert cfg_change.metadata["op"] == "remove_all"

    assert daemon_end.event_type == "audit_daemon_stopped"
    assert daemon_end.severity == "high"
    assert daemon_end.username == "alice"
