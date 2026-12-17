"""Parser and multi-line record grouper for Linux Auditd (/var/log/audit/audit.log)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re
import socket
from typing import Any

from lsa.models import Event
from lsa.parsers.base import clean_log_line
from lsa.parsers.time_utils import parse_epoch_seconds_to_utc

_AUDIT_HEADER_RE = re.compile(
    r"^(?:node=(?P<node>\S+)\s+)?"
    r"type=(?P<rtype>[A-Z0-9_]+)\s+"
    r"msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\):\s*"
    r"(?P<body>.*)$"
)

# Captures key="quoted", key='single quoted', or key=unquoted preserving original key case.
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_]+)="
    r"(?:"
    r'"(?P<dquote>[^"]*)"|'
    r"'(?P<squote>[^']*)'|"
    r"(?P<bare>\S+)"
    r")"
)

_HEX_RE = re.compile(r"^[0-9A-Fa-f]{2,}$")
_UNSET_AUID = 4294967295
_FILE_WATCH_KEYS = frozenset({"lsa_identity", "lsa_sudoers", "lsa_ssh_config", "lsa_cron"})


def decode_audit_hex(value: str, *, was_quoted: bool = False) -> str:
    """Decode Linux auditd hex-encoded strings (e.g., PROCTITLE/EXECVE/PATH).

    Auditd wraps plain ASCII strings in double quotes and leaves hex-encoded values unquoted.
    NUL separators (0x00) inside PROCTITLE are converted to spaces.
    """
    if was_quoted or not value:
        return value
    if len(value) % 2 != 0 or not _HEX_RE.match(value):
        return value
    try:
        raw_bytes = bytes.fromhex(value)
    except ValueError:
        return value
    decoded = raw_bytes.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    return decoded if decoded else value


def parse_audit_kv(body: str) -> tuple[dict[str, str], set[str]]:
    """Parse key=value pairs from an audit record body.

    Returns:
        (fields_dict, quoted_keys_set) preserving original key case so `uid` and `UID`
        in Ubuntu `format=enriched` logs remain distinct.
    """
    fields: dict[str, str] = {}
    quoted_keys: set[str] = set()
    for match in _KV_RE.finditer(body):
        key = match.group("key")
        if match.group("dquote") is not None:
            fields[key] = match.group("dquote")
            quoted_keys.add(key)
        elif match.group("squote") is not None:
            fields[key] = match.group("squote")
            quoted_keys.add(key)
        else:
            fields[key] = match.group("bare")
    return fields, quoted_keys


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _normalize_auid(value: str | None) -> int | None:
    parsed = _safe_int(value)
    if parsed is None or parsed < 0 or parsed == _UNSET_AUID:
        return None
    return parsed


def _clean_user_label(value: str | None) -> str | None:
    if not value or value in {"unset", "(none)", "?", "(null)"}:
        return None
    return value


@dataclass
class _AuditRecord:
    rtype: str
    fields: dict[str, str]
    quoted_keys: set[str]
    raw_line: str


@dataclass
class _AuditGroup:
    epoch: str
    serial: str
    host: str
    records: list[_AuditRecord] = field(default_factory=list)


class AuditdParser:
    """Stateful multi-line grouper and normalizer for Linux Auditd logs."""

    def __init__(self, *, default_host: str | None = None) -> None:
        self.default_host = default_host if default_host is not None else socket.gethostname()
        self._current_group: _AuditGroup | None = None

    def feed_line(self, line: str) -> list[Event]:
        """Feed one raw audit.log line; returns 0 or 1 completed Event when a group closes."""
        # Linux auditd `format=enriched` separates kernel fields from enriched fields
        # (ARCH, SYSCALL, AUID, UID, EUID) using ASCII 0x1D (Group Separator).
        raw = clean_log_line(line).replace("\x1d", " ")
        if not raw:
            return []

        match = _AUDIT_HEADER_RE.match(raw)
        if match is None:
            return []

        rtype = match.group("rtype")
        epoch = match.group("epoch")
        serial = match.group("serial")
        host = match.group("node") or self.default_host
        fields, quoted_keys = parse_audit_kv(match.group("body"))
        record = _AuditRecord(rtype=rtype, fields=fields, quoted_keys=quoted_keys, raw_line=raw)

        emitted: list[Event] = []

        if self._current_group is not None and (
            self._current_group.serial != serial or self._current_group.epoch != epoch
        ):
            event = self._finalize_group(self._current_group)
            if event is not None:
                emitted.append(event)
            self._current_group = None

        if self._current_group is None:
            self._current_group = _AuditGroup(epoch=epoch, serial=serial, host=host)

        if rtype == "EOE":
            self._current_group.records.append(record)
            event = self._finalize_group(self._current_group)
            if event is not None:
                emitted.append(event)
            self._current_group = None
            return emitted

        self._current_group.records.append(record)
        return emitted

    def flush(self) -> list[Event]:
        """Flush any buffered multi-line audit group at end of batch/file."""
        if self._current_group is None:
            return []
        group = self._current_group
        self._current_group = None
        event = self._finalize_group(group)
        return [event] if event is not None else []

    def parse_lines(self, lines: Iterable[str]) -> list[Event]:
        """Parse an entire iterable of audit.log lines and flush the trailing group."""
        events: list[Event] = []
        for line in lines:
            events.extend(self.feed_line(line))
        events.extend(self.flush())
        return events

    def _finalize_group(self, group: _AuditGroup) -> Event | None:
        try:
            timestamp = parse_epoch_seconds_to_utc(group.epoch)
        except ValueError:
            return None

        raw_log = "\n".join(rec.raw_line for rec in group.records)
        by_type: dict[str, list[_AuditRecord]] = {}
        for rec in group.records:
            by_type.setdefault(rec.rtype, []).append(rec)

        # 1. Audit daemon shutdown / tampering
        if "DAEMON_END" in by_type:
            rec = by_type["DAEMON_END"][0]
            return Event(
                timestamp=timestamp,
                source="auditd",
                category="system",
                event_type="audit_daemon_stopped",
                outcome="success" if rec.fields.get("res") == "success" else "unknown",
                severity="high",
                host=group.host,
                username=_clean_user_label(rec.fields.get("AUID"))
                or _clean_user_label(rec.fields.get("UID")),
                uid=_safe_int(rec.fields.get("uid")),
                auid=_normalize_auid(rec.fields.get("auid")),
                pid=_safe_int(rec.fields.get("pid")),
                process_name="auditd",
                metadata={"audit_serial": group.serial, "op": rec.fields.get("op")},
                raw_log=raw_log,
            )

        # 2. Audit rule / configuration changes (e.g., auditctl -D)
        if "CONFIG_CHANGE" in by_type:
            return self._build_config_change_event(group, timestamp, raw_log, by_type)

        # 3. Syscall-based events (file watch, account tools, privileged exec)
        if "SYSCALL" in by_type:
            return self._build_syscall_event(group, timestamp, raw_log, by_type)

        return None

    def _build_config_change_event(
        self,
        group: _AuditGroup,
        timestamp: str,
        raw_log: str,
        by_type: dict[str, list[_AuditRecord]],
    ) -> Event | None:
        cfg = by_type["CONFIG_CHANGE"][0]
        op = cfg.fields.get("op", "")
        raw_key = cfg.fields.get("key")
        audit_key = None if raw_key in {None, "(null)"} else raw_key

        # Ignore routine boot-time rule additions unless needed; flag deletions/modifications clearly.
        if op == "add_rule":
            return None

        syscall_rec = by_type.get("SYSCALL", [None])[0]
        command = self._extract_command(by_type, syscall_rec)
        auid = _normalize_auid(
            cfg.fields.get("auid")
            or (syscall_rec.fields.get("auid") if syscall_rec else None)
        )
        uid = _safe_int(
            cfg.fields.get("uid")
            or (syscall_rec.fields.get("uid") if syscall_rec else None)
        )
        username = (
            _clean_user_label(cfg.fields.get("AUID"))
            or _clean_user_label(syscall_rec.fields.get("AUID") if syscall_rec else None)
            or _clean_user_label(syscall_rec.fields.get("UID") if syscall_rec else None)
        )
        pid = _safe_int(syscall_rec.fields.get("pid") if syscall_rec else None)
        ppid = _safe_int(syscall_rec.fields.get("ppid") if syscall_rec else None)
        proc = (
            syscall_rec.fields.get("comm")
            if syscall_rec and syscall_rec.fields.get("comm")
            else "auditctl"
        )

        severity = "high" if op in {"remove_rule", "remove_all", "set"} else "medium"
        outcome = "success" if cfg.fields.get("res") in {"1", "yes", "success"} else "failure"

        return Event(
            timestamp=timestamp,
            source="auditd",
            category="system",
            event_type="audit_config_change",
            outcome=outcome,
            severity=severity,
            host=group.host,
            username=username,
            uid=uid,
            auid=auid,
            process_name=proc,
            pid=pid,
            ppid=ppid,
            command=command,
            audit_key=audit_key,
            metadata={"audit_serial": group.serial, "op": op},
            raw_log=raw_log,
        )

    def _build_syscall_event(
        self,
        group: _AuditGroup,
        timestamp: str,
        raw_log: str,
        by_type: dict[str, list[_AuditRecord]],
    ) -> Event | None:
        sc = by_type["SYSCALL"][0]
        raw_key = sc.fields.get("key")
        audit_key = None if raw_key in {None, "(null)"} else raw_key

        # Only emit keyed security-relevant syscall records (avoids noisy unkeyed syscalls)
        if audit_key is None:
            return None

        auid = _normalize_auid(sc.fields.get("auid"))
        uid = _safe_int(sc.fields.get("uid"))
        pid = _safe_int(sc.fields.get("pid"))
        ppid = _safe_int(sc.fields.get("ppid"))

        auid_name = _clean_user_label(sc.fields.get("AUID"))
        uid_name = _clean_user_label(sc.fields.get("UID"))
        euid_name = _clean_user_label(sc.fields.get("EUID"))
        username = auid_name or uid_name
        target_user = euid_name if euid_name and euid_name != username else None

        comm_raw = sc.fields.get("comm")
        process_name = (
            decode_audit_hex(comm_raw, was_quoted=("comm" in sc.quoted_keys))
            if comm_raw is not None
            else None
        )
        command = self._extract_command(by_type, sc)
        target_path = self._extract_target_path(by_type)

        success_flag = sc.fields.get("success")
        outcome = (
            "success"
            if success_flag == "yes"
            else "failure"
            if success_flag == "no"
            else "unknown"
        )

        category, event_type, severity = self._classify_key(audit_key)
        meta: dict[str, Any] = {
            "audit_serial": group.serial,
            "syscall": sc.fields.get("SYSCALL") or sc.fields.get("syscall"),
            "exe": sc.fields.get("exe"),
        }
        if sc.fields.get("tty") and sc.fields.get("tty") != "(none)":
            meta["tty"] = sc.fields["tty"]

        return Event(
            timestamp=timestamp,
            source="auditd",
            category=category,
            event_type=event_type,
            outcome=outcome,
            severity=severity,
            host=group.host,
            username=username,
            target_user=target_user,
            uid=uid,
            auid=auid,
            process_name=process_name,
            pid=pid,
            ppid=ppid,
            command=command,
            target_path=target_path,
            audit_key=audit_key,
            metadata=meta,
            raw_log=raw_log,
        )

    @staticmethod
    def _classify_key(audit_key: str) -> tuple[str, str, str]:
        if audit_key == "lsa_audit_config":
            return ("system", "audit_config_change", "high")
        if audit_key in _FILE_WATCH_KEYS:
            sev = "high" if audit_key in {"lsa_identity", "lsa_sudoers"} else "medium"
            return ("file", "file_modified", sev)
        if audit_key == "lsa_account_mgmt":
            return ("account", "account_cmd_exec", "medium")
        if audit_key == "lsa_priv_exec":
            return ("process", "privileged_exec", "low")
        return ("process", "audit_syscall", "info")

    @staticmethod
    def _extract_command(
        by_type: dict[str, list[_AuditRecord]],
        syscall_rec: _AuditRecord | None,
    ) -> str | None:
        if "EXECVE" in by_type:
            execve = by_type["EXECVE"][0]
            arg_items: list[tuple[int, str]] = []
            for key, value in execve.fields.items():
                if key.startswith("a") and key[1:].isdigit():
                    decoded = decode_audit_hex(value, was_quoted=(key in execve.quoted_keys))
                    arg_items.append((int(key[1:]), decoded))
            if arg_items:
                arg_items.sort(key=lambda pair: pair[0])
                return " ".join(val for _, val in arg_items)

        if "PROCTITLE" in by_type:
            pt = by_type["PROCTITLE"][0]
            raw_pt = pt.fields.get("proctitle")
            if raw_pt:
                return decode_audit_hex(
                    raw_pt, was_quoted=("proctitle" in pt.quoted_keys)
                )

        if syscall_rec is not None:
            return syscall_rec.fields.get("exe")
        return None

    @staticmethod
    def _extract_target_path(by_type: dict[str, list[_AuditRecord]]) -> str | None:
        cwd: str | None = None
        if "CWD" in by_type:
            cwd_rec = by_type["CWD"][0]
            raw_cwd = cwd_rec.fields.get("cwd")
            if raw_cwd:
                cwd = decode_audit_hex(raw_cwd, was_quoted=("cwd" in cwd_rec.quoted_keys))

        path_recs = by_type.get("PATH", [])
        if not path_recs:
            return None

        # Prefer NORMAL / CREATE / DELETE targets over PARENT directory records
        priority = {"NORMAL": 0, "CREATE": 1, "DELETE": 2, "UNKNOWN": 3, "PARENT": 4}
        candidates: list[tuple[int, str]] = []
        for rec in path_recs:
            raw_name = rec.fields.get("name")
            if not raw_name or raw_name == "(null)":
                continue
            name = decode_audit_hex(raw_name, was_quoted=("name" in rec.quoted_keys))
            if not name.startswith("/") and cwd:
                name = str(PurePosixPath(cwd) / name)
            nametype = rec.fields.get("nametype", "UNKNOWN").upper()
            candidates.append((priority.get(nametype, 5), name))

        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0])
        return candidates[0][1]
