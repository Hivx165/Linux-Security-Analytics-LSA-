"""Environment and least-privilege readiness checks for LSA (Phase 0)."""

from __future__ import annotations

from dataclasses import dataclass
import getpass
import grp
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from typing import Literal

from lsa.config import AppConfig

CheckStatus = Literal["PASS", "WARN", "FAIL"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str
    remediation: str | None = None


def check_non_root() -> CheckResult:
    """Verify LSA is not running as root (principle of least privilege)."""
    euid = os.geteuid()
    user = getpass.getuser()
    group_names: list[str] = []
    for gid in os.getgroups():
        try:
            group_names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            group_names.append(str(gid))

    if euid == 0:
        return CheckResult(
            name="Least Privilege (Non-root)",
            status="WARN",
            detail="Running as root (euid=0). LSA is designed to run as a non-root user.",
            remediation="Run LSA as a regular user belonging to group 'adm' (and/or 'systemd-journal').",
        )

    return CheckResult(
        name="Least Privilege (Non-root)",
        status="PASS",
        detail=f"Running as '{user}' (euid={euid}, groups={', '.join(group_names)}).",
    )


def check_runtime() -> CheckResult:
    """Verify Python version and SQLite runtime."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info < (3, 10):
        return CheckResult(
            name="Python & SQLite Runtime",
            status="FAIL",
            detail=f"Python {py_ver} is below minimum required 3.10.",
            remediation="Install Python 3.10 or newer.",
        )

    return CheckResult(
        name="Python & SQLite Runtime",
        status="PASS",
        detail=f"Python {py_ver}, SQLite {sqlite3.sqlite_version}.",
    )


def check_readable_file(name: str, path: Path, remediation: str) -> CheckResult:
    """Verify a log file exists and can be opened for reading by the current user."""
    if not path.exists():
        return CheckResult(
            name=name,
            status="FAIL",
            detail=f"File not found: {path}",
            remediation=remediation,
        )

    if not path.is_file():
        return CheckResult(
            name=name,
            status="FAIL",
            detail=f"Path is not a regular file: {path}",
            remediation=remediation,
        )

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.read(1)
    except PermissionError:
        return CheckResult(
            name=name,
            status="FAIL",
            detail=f"Permission denied reading {path}.",
            remediation=remediation,
        )
    except OSError as exc:
        return CheckResult(
            name=name,
            status="FAIL",
            detail=f"Unable to read {path}: {exc}",
            remediation=remediation,
        )

    return CheckResult(
        name=name,
        status="PASS",
        detail=f"Readable file: {path}",
    )


def check_journald() -> CheckResult:
    """Verify journalctl JSON access without root privileges."""
    try:
        proc = subprocess.run(
            ["journalctl", "-n", "1", "-o", "json", "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError:
        return CheckResult(
            name="Journald Source",
            status="FAIL",
            detail="journalctl binary not found in PATH.",
            remediation="Ensure systemd-journald is installed and journalctl is available.",
        )
    except subprocess.TimeoutExpired:
        return CheckResult(
            name="Journald Source",
            status="FAIL",
            detail="journalctl timed out after 5 seconds.",
            remediation="Check systemd-journald service health with `systemctl status systemd-journald`.",
        )

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        return CheckResult(
            name="Journald Source",
            status="FAIL",
            detail=f"journalctl failed: {err}",
            remediation="Add your user to group 'adm' or 'systemd-journal' and re-login.",
        )

    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return CheckResult(
            name="Journald Source",
            status="WARN",
            detail="journalctl succeeded but returned no log entries.",
            remediation="Verify your user has permission to read system journal entries (groups 'adm' or 'systemd-journal').",
        )

    try:
        parsed = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        return CheckResult(
            name="Journald Source",
            status="FAIL",
            detail=f"journalctl output was not valid JSON: {exc}",
            remediation="Check journalctl version and output format.",
        )

    if not isinstance(parsed, dict) or "__CURSOR" not in parsed:
        return CheckResult(
            name="Journald Source",
            status="WARN",
            detail="journalctl JSON entry missing expected '__CURSOR' field.",
        )

    return CheckResult(
        name="Journald Source",
        status="PASS",
        detail="journalctl JSON query succeeded with cursor support.",
    )


def run_environment_checks(config: AppConfig) -> list[CheckResult]:
    """Run all Phase 0 environment readiness checks."""
    results: list[CheckResult] = [
        check_non_root(),
        check_runtime(),
    ]

    if config.sources.ssh.enabled:
        results.append(
            check_readable_file(
                name="SSH Log Source",
                path=config.sources.ssh.path,
                remediation=(
                    "Ensure rsyslog and openssh-server are active, and your user is in group 'adm' "
                    "to read /var/log/auth.log."
                ),
            )
        )

    if config.sources.journald.enabled:
        results.append(check_journald())

    if config.sources.auditd.enabled:
        results.append(
            check_readable_file(
                name="Auditd Log Source",
                path=config.sources.auditd.path,
                remediation=(
                    "Install auditd (`sudo apt install -y auditd`), set `log_group = adm` in "
                    "/etc/audit/auditd.conf, deploy config/auditd/99-lsa.rules, and restart auditd."
                ),
            )
        )

    return results
