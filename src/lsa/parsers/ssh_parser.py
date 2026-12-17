"""Parser and normalizer for OpenSSH authentication logs (/var/log/auth.log)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import tzinfo
import re

from lsa.config import DEFAULT_SSH_IDENTIFIERS
from lsa.models import Event
from lsa.parsers.base import clean_log_line
from lsa.parsers.time_utils import (
    parse_rfc3339_to_utc,
    parse_syslog_timestamp_to_utc,
)

# RFC 3339 header (Ubuntu default rsyslog):
# 2026-12-17T15:02:41.413523+07:00 host sshd-auth[2313]: message
_RFC3339_HEADER_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

# Classic BSD syslog header (legacy/sample logs):
# Dec 17 15:02:41 host sshd[2313]: message
_SYSLOG_HEADER_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

# Canonical OpenSSH authentication messages (linear patterns, safe against ReDoS)
_FAILED_AUTH_RE = re.compile(
    r"^Failed\s+(?P<method>password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

_ACCEPTED_AUTH_RE = re.compile(
    r"^Accepted\s+(?P<method>password|publickey|keyboard-interactive/pam|gssapi-with-mic)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_MAX_AUTH_RE = re.compile(
    r"^error:\s+maximum authentication attempts exceeded for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

_PREAUTH_DISCONNECT_RE = re.compile(
    r"^(?:Disconnected from|Connection closed by)\s+"
    r"(?:(?:authenticating|invalid)\s+user\s+(?P<user>\S+)\s+)?"
    r"(?P<ip>\S+)\s+port\s+(?P<port>\d+).*\[preauth\]$"
)


class SSHParser:
    """Parse OpenSSH lines from auth.log (supports OpenSSH 10.x sshd/sshd-session/sshd-auth)."""

    def __init__(
        self,
        *,
        identifiers: Sequence[str] = DEFAULT_SSH_IDENTIFIERS,
        default_year: int | None = None,
        local_tz: tzinfo | None = None,
    ) -> None:
        self.identifiers = frozenset(identifiers)
        self.default_year = default_year
        self.local_tz = local_tz

    def parse_line(self, line: str) -> Event | None:
        """Parse a single auth.log line into a normalized Event, or None if unrelated."""
        raw = clean_log_line(line)
        if not raw:
            return None

        match = _RFC3339_HEADER_RE.match(raw)
        is_rfc3339 = True
        if match is None:
            match = _SYSLOG_HEADER_RE.match(raw)
            is_rfc3339 = False
        if match is None:
            return None

        proc = match.group("proc")
        if proc not in self.identifiers:
            return None

        try:
            timestamp = (
                parse_rfc3339_to_utc(match.group("ts"))
                if is_rfc3339
                else parse_syslog_timestamp_to_utc(
                    match.group("ts"),
                    default_year=self.default_year,
                    local_tz=self.local_tz,
                )
            )
        except ValueError:
            return None

        host = match.group("host")
        pid_str = match.group("pid")
        pid = int(pid_str) if pid_str is not None else None
        msg = match.group("msg").strip()

        return self._parse_message(
            timestamp=timestamp,
            host=host,
            process_name=proc,
            pid=pid,
            msg=msg,
            raw_log=raw,
        )

    def parse_lines(self, lines: Iterable[str]) -> list[Event]:
        """Parse an iterable of auth.log lines, skipping unrelated or malformed entries."""
        events: list[Event] = []
        for line in lines:
            event = self.parse_line(line)
            if event is not None:
                events.append(event)
        return events

    def _parse_message(
        self,
        *,
        timestamp: str,
        host: str,
        process_name: str,
        pid: int | None,
        msg: str,
        raw_log: str,
    ) -> Event | None:
        m = _FAILED_AUTH_RE.match(msg)
        if m:
            user = m.group("user")
            return Event(
                timestamp=timestamp,
                source="ssh",
                category="authentication",
                event_type="ssh_login_failed",
                outcome="failure",
                severity="medium" if user == "root" else "low",
                host=host,
                username=user,
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                process_name=process_name,
                pid=pid,
                metadata={
                    "auth_method": m.group("method"),
                    "invalid_user": bool(m.group("invalid")),
                },
                raw_log=raw_log,
            )

        m = _ACCEPTED_AUTH_RE.match(msg)
        if m:
            user = m.group("user")
            return Event(
                timestamp=timestamp,
                source="ssh",
                category="authentication",
                event_type="ssh_login_success",
                outcome="success",
                severity="medium" if user == "root" else "info",
                host=host,
                username=user,
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                process_name=process_name,
                pid=pid,
                metadata={"auth_method": m.group("method")},
                raw_log=raw_log,
            )

        m = _INVALID_USER_RE.match(msg)
        if m:
            port_str = m.group("port")
            return Event(
                timestamp=timestamp,
                source="ssh",
                category="authentication",
                event_type="ssh_invalid_user",
                outcome="failure",
                severity="low",
                host=host,
                username=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(port_str) if port_str is not None else None,
                process_name=process_name,
                pid=pid,
                raw_log=raw_log,
            )

        m = _MAX_AUTH_RE.match(msg)
        if m:
            return Event(
                timestamp=timestamp,
                source="ssh",
                category="authentication",
                event_type="ssh_max_auth_exceeded",
                outcome="failure",
                severity="medium",
                host=host,
                username=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                process_name=process_name,
                pid=pid,
                metadata={"invalid_user": bool(m.group("invalid"))},
                raw_log=raw_log,
            )

        m = _PREAUTH_DISCONNECT_RE.match(msg)
        if m:
            return Event(
                timestamp=timestamp,
                source="ssh",
                category="authentication",
                event_type="ssh_preauth_disconnect",
                outcome="failure",
                severity="info",
                host=host,
                username=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                process_name=process_name,
                pid=pid,
                raw_log=raw_log,
            )

        return None
