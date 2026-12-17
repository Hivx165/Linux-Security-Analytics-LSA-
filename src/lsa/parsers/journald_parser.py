"""Parser and normalizer for systemd-journald JSON entries."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
import json
import re
from typing import Any

from lsa.config import DEFAULT_SSH_IDENTIFIERS
from lsa.models import Event
from lsa.parsers.base import clean_log_line
from lsa.parsers.time_utils import parse_epoch_micros_to_utc

_ACCOUNT_TOOLS = frozenset(
    {"useradd", "usermod", "userdel", "groupadd", "groupmod", "passwd", "chpasswd"}
)
_MONITORED_SERVICES = frozenset(
    {"auditd.service", "rsyslog.service", "ssh.service", "sshd.service"}
)

# sudo (classic sudo + Ubuntu 26.04 sudo-rs):
# "hieu2k5cht : TTY=/dev/pts/2 ; PWD=/home/... ; USER=root ; COMMAND=/usr/sbin/auditctl -l"
_SUDO_NOT_IN_SUDOERS_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*user NOT in sudoers\s*;.*?"
    r"(?:USER=(?P<target_user>\S+)\s*;\s*)?"
    r"(?:COMMAND=(?P<command>.+))?$"
)
_SUDO_INCORRECT_PW_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?P<attempts>\d+\s+)?incorrect password attempts?\s*;.*?"
    r"(?:USER=(?P<target_user>\S+)\s*;\s*)?"
    r"(?:COMMAND=(?P<command>.+))?$"
)
_SUDO_EXEC_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*?\bUSER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_PAM_AUTH_FAIL_RE = re.compile(
    r"pam_unix\((?P<service>sudo|su):auth\):\s*authentication failure;.*?\buser=(?P<user>\S*)"
)

# su messages
_SU_SUCCESS_RE = re.compile(
    r"^(?:Successful su for (?P<target>\S+) by (?P<user>\S+)|"
    r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target2>\S+?)(?:\(uid=\d+\))?\s+by\s+(?P<user2>\S+?)(?:\(uid=\d+\))?)$"
)
_SU_FAILED_RE = re.compile(
    r"^(?:FAILED SU \(to (?P<target>\S+)\)\s+(?P<user>\S+)|"
    r"FAILED su for (?P<target2>\S+) by (?P<user2>\S+))"
)

# Account management messages
_USERADD_RE = re.compile(r"new user:\s*name=(?P<target>[^,\s]+)")
_USERDEL_RE = re.compile(r"delete user ['\"](?P<target>[^'\"]+)['\"]")
_USERMOD_GROUP_RE = re.compile(
    r"add ['\"](?P<target>[^'\"]+)['\"] to (?:shadow )?group ['\"](?P<group>[^'\"]+)['\"]"
)
_PASSWD_CHANGED_RE = re.compile(r"password changed for (?P<target>\S+)")

# systemd service lifecycle
_SERVICE_STOPPED_RE = re.compile(
    r"^(?:Stopped\s+.*?(?P<unit>auditd|rsyslog|sshd?)(?:\.service)?|"
    r"(?P<unit2>auditd|rsyslog|sshd?)\.service:\s*(?:Deactivated successfully|Failed with result))",
    re.IGNORECASE,
)
_SERVICE_STARTED_RE = re.compile(
    r"^Started\s+.*?(?P<unit>auditd|rsyslog|sshd?)(?:\.service)?",
    re.IGNORECASE,
)


def _decode_message(raw_msg: Any) -> str:
    """Journald encodes non-UTF8 MESSAGE values as an array of byte integers."""
    if isinstance(raw_msg, str):
        return raw_msg
    if isinstance(raw_msg, list) and all(isinstance(b, int) and 0 <= b <= 255 for b in raw_msg):
        return bytes(raw_msg).decode("utf-8", errors="replace")
    return ""


def _safe_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class JournaldParser:
    """Parse structured JSON entries emitted by `journalctl -o json`."""

    def __init__(
        self,
        *,
        exclude_identifiers: Sequence[str] = DEFAULT_SSH_IDENTIFIERS,
    ) -> None:
        self.exclude_identifiers = frozenset(exclude_identifiers)

    def parse_entry(self, entry: dict[str, Any], *, raw_line: str | None = None) -> Event | None:
        """Normalize a single Journald JSON dictionary into an Event, or None if ignored."""
        if not isinstance(entry, dict):
            return None

        ident = str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "").strip()
        if not ident or ident in self.exclude_identifiers:
            return None

        raw_ts = entry.get("__REALTIME_TIMESTAMP")
        if raw_ts is None:
            return None
        try:
            timestamp = parse_epoch_micros_to_utc(raw_ts)
        except (TypeError, ValueError):
            return None

        message = _decode_message(entry.get("MESSAGE")).strip()
        if not message:
            return None

        host = str(entry.get("_HOSTNAME") or "")
        pid = _safe_int(entry.get("_PID"))
        uid = _safe_int(entry.get("_UID"))
        unit = str(entry.get("_SYSTEMD_UNIT") or entry.get("UNIT") or "")
        cursor = str(entry.get("__CURSOR") or "")
        raw_log = (
            raw_line
            if raw_line is not None
            else json.dumps(entry, sort_keys=True, ensure_ascii=False)
        )

        base_meta: dict[str, Any] = {"syslog_identifier": ident}
        if unit:
            base_meta["systemd_unit"] = unit
        if cursor:
            base_meta["journal_cursor"] = cursor

        if ident == "sudo":
            return self._parse_sudo(
                timestamp=timestamp,
                host=host,
                pid=pid,
                uid=uid,
                message=message,
                base_meta=base_meta,
                raw_log=raw_log,
            )

        if ident == "su":
            return self._parse_su(
                timestamp=timestamp,
                host=host,
                pid=pid,
                uid=uid,
                message=message,
                base_meta=base_meta,
                raw_log=raw_log,
            )

        if ident in _ACCOUNT_TOOLS:
            return self._parse_account_tool(
                timestamp=timestamp,
                host=host,
                ident=ident,
                pid=pid,
                uid=uid,
                message=message,
                base_meta=base_meta,
                raw_log=raw_log,
            )

        if ident == "systemd":
            return self._parse_systemd(
                timestamp=timestamp,
                host=host,
                pid=pid,
                uid=uid,
                unit=unit,
                message=message,
                base_meta=base_meta,
                raw_log=raw_log,
            )

        return None

    def parse_line(self, line: str) -> Event | None:
        """Parse one NDJSON line produced by `journalctl -o json`."""
        cleaned = clean_log_line(line)
        if not cleaned:
            return None
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        return self.parse_entry(parsed, raw_line=cleaned)

    def parse_lines(self, lines: Iterable[str]) -> list[Event]:
        """Parse an iterable of Journald JSON lines."""
        events: list[Event] = []
        for line in lines:
            event = self.parse_line(line)
            if event is not None:
                events.append(event)
        return events

    def _parse_sudo(
        self,
        *,
        timestamp: str,
        host: str,
        pid: int | None,
        uid: int | None,
        message: str,
        base_meta: dict[str, Any],
        raw_log: str,
    ) -> Event | None:
        m = _SUDO_NOT_IN_SUDOERS_RE.match(message)
        if m:
            meta = {**base_meta, "reason": "not_in_sudoers"}
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="sudo_failed",
                outcome="failure",
                severity="high",
                host=host,
                username=m.group("user"),
                target_user=m.group("target_user"),
                uid=uid,
                process_name="sudo",
                pid=pid,
                command=m.group("command").strip() if m.group("command") else None,
                metadata=meta,
                raw_log=raw_log,
            )

        m = _SUDO_INCORRECT_PW_RE.match(message)
        if m:
            meta = {**base_meta, "reason": "incorrect_password"}
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="sudo_failed",
                outcome="failure",
                severity="medium",
                host=host,
                username=m.group("user"),
                target_user=m.group("target_user"),
                uid=uid,
                process_name="sudo",
                pid=pid,
                command=m.group("command").strip() if m.group("command") else None,
                metadata=meta,
                raw_log=raw_log,
            )

        m = _PAM_AUTH_FAIL_RE.search(message)
        if m and m.group("service") == "sudo":
            user = m.group("user") or None
            meta = {**base_meta, "reason": "pam_auth_failure"}
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="sudo_failed",
                outcome="failure",
                severity="medium",
                host=host,
                username=user,
                uid=uid,
                process_name="sudo",
                pid=pid,
                metadata=meta,
                raw_log=raw_log,
            )

        m = _SUDO_EXEC_RE.match(message)
        if m:
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="sudo_exec",
                outcome="success",
                severity="low",
                host=host,
                username=m.group("user"),
                target_user=m.group("target_user"),
                uid=uid,
                process_name="sudo",
                pid=pid,
                command=m.group("command").strip(),
                metadata=base_meta,
                raw_log=raw_log,
            )

        return None

    def _parse_su(
        self,
        *,
        timestamp: str,
        host: str,
        pid: int | None,
        uid: int | None,
        message: str,
        base_meta: dict[str, Any],
        raw_log: str,
    ) -> Event | None:
        m = _SU_FAILED_RE.match(message)
        if m:
            target = m.group("target") or m.group("target2")
            user = m.group("user") or m.group("user2")
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="su_failed",
                outcome="failure",
                severity="medium",
                host=host,
                username=user,
                target_user=target,
                uid=uid,
                process_name="su",
                pid=pid,
                metadata=base_meta,
                raw_log=raw_log,
            )

        m = _PAM_AUTH_FAIL_RE.search(message)
        if m and m.group("service") == "su":
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="su_failed",
                outcome="failure",
                severity="medium",
                host=host,
                username=m.group("user") or None,
                uid=uid,
                process_name="su",
                pid=pid,
                metadata={**base_meta, "reason": "pam_auth_failure"},
                raw_log=raw_log,
            )

        m = _SU_SUCCESS_RE.match(message)
        if m:
            target = m.group("target") or m.group("target2")
            user = m.group("user") or m.group("user2")
            return Event(
                timestamp=timestamp,
                source="journald",
                category="privilege",
                event_type="su_exec",
                outcome="success",
                severity="low",
                host=host,
                username=user,
                target_user=target,
                uid=uid,
                process_name="su",
                pid=pid,
                metadata=base_meta,
                raw_log=raw_log,
            )

        return None

    def _parse_account_tool(
        self,
        *,
        timestamp: str,
        host: str,
        ident: str,
        pid: int | None,
        uid: int | None,
        message: str,
        base_meta: dict[str, Any],
        raw_log: str,
    ) -> Event | None:
        m = _USERADD_RE.search(message)
        if m:
            return Event(
                timestamp=timestamp,
                source="journald",
                category="account",
                event_type="user_created",
                outcome="success",
                severity="medium",
                host=host,
                target_user=m.group("target"),
                uid=uid,
                process_name=ident,
                pid=pid,
                metadata=base_meta,
                raw_log=raw_log,
            )

        m = _USERDEL_RE.search(message)
        if m:
            return Event(
                timestamp=timestamp,
                source="journald",
                category="account",
                event_type="user_deleted",
                outcome="success",
                severity="medium",
                host=host,
                target_user=m.group("target"),
                uid=uid,
                process_name=ident,
                pid=pid,
                metadata=base_meta,
                raw_log=raw_log,
            )

        m = _USERMOD_GROUP_RE.search(message)
        if m:
            group_name = m.group("group")
            sev = "high" if group_name in {"sudo", "adm", "docker", "root", "wheel"} else "medium"
            return Event(
                timestamp=timestamp,
                source="journald",
                category="account",
                event_type="user_group_modified",
                outcome="success",
                severity=sev,
                host=host,
                target_user=m.group("target"),
                uid=uid,
                process_name=ident,
                pid=pid,
                metadata={**base_meta, "group": group_name},
                raw_log=raw_log,
            )

        m = _PASSWD_CHANGED_RE.search(message)
        if m:
            return Event(
                timestamp=timestamp,
                source="journald",
                category="account",
                event_type="password_changed",
                outcome="success",
                severity="medium",
                host=host,
                target_user=m.group("target"),
                uid=uid,
                process_name=ident,
                pid=pid,
                metadata=base_meta,
                raw_log=raw_log,
            )

        return None

    def _parse_systemd(
        self,
        *,
        timestamp: str,
        host: str,
        pid: int | None,
        uid: int | None,
        unit: str,
        message: str,
        base_meta: dict[str, Any],
        raw_log: str,
    ) -> Event | None:
        monitored_unit = unit if unit in _MONITORED_SERVICES else ""

        m = _SERVICE_STOPPED_RE.match(message)
        if m:
            svc_base = (m.group("unit") or m.group("unit2") or "").lower()
            target_unit = monitored_unit or f"{svc_base}.service"
            severity = "high" if svc_base in {"auditd", "rsyslog"} else "medium"
            return Event(
                timestamp=timestamp,
                source="journald",
                category="service",
                event_type="service_stopped",
                outcome="success",
                severity=severity,
                host=host,
                uid=uid,
                process_name="systemd",
                pid=pid,
                target_path=target_unit,
                metadata={**base_meta, "service": target_unit, "message": message},
                raw_log=raw_log,
            )

        m = _SERVICE_STARTED_RE.match(message)
        if m:
            svc_base = m.group("unit").lower()
            target_unit = monitored_unit or f"{svc_base}.service"
            return Event(
                timestamp=timestamp,
                source="journald",
                category="service",
                event_type="service_started",
                outcome="success",
                severity="info",
                host=host,
                uid=uid,
                process_name="systemd",
                pid=pid,
                target_path=target_unit,
                metadata={**base_meta, "service": target_unit, "message": message},
                raw_log=raw_log,
            )

        return None
