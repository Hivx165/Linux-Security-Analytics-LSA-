"""Unit tests for Phase 0 configuration loading and environment readiness checks."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from lsa.cli import main
from lsa.config import AppConfig, load_config
from lsa.env_check import (
    CheckResult,
    check_journald,
    check_non_root,
    check_readable_file,
    check_runtime,
)


def test_load_config_defaults_when_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    config = load_config()
    assert config == AppConfig()
    assert "sshd-session" in config.sources.ssh.identifiers
    assert "sshd-auth" in config.sources.journald.exclude_identifiers


def test_load_config_from_yaml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "lsa.yaml"
    cfg_file.write_text(
        """
database:
  path: custom/test.db
sources:
  ssh:
    enabled: true
    path: /tmp/auth.log
    identifiers:
      - sshd
  journald:
    enabled: false
  auditd:
    enabled: true
    path: /tmp/audit.log
rules:
  detection_dir: my_rules/det
  correlation_dir: my_rules/cor
""".strip(),
        encoding="utf-8",
    )

    config = load_config(cfg_file)
    assert config.database.path == Path("custom/test.db")
    assert config.sources.ssh.path == Path("/tmp/auth.log")
    assert config.sources.ssh.identifiers == ("sshd",)
    assert config.sources.journald.enabled is False
    assert config.sources.auditd.path == Path("/tmp/audit.log")
    assert config.rules.detection_dir == Path("my_rules/det")


def test_load_config_missing_explicit_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "does_not_exist.yaml")


def test_check_non_root_warns_for_root() -> None:
    with (
        patch("lsa.env_check.os.geteuid", return_value=0),
        patch("lsa.env_check.getpass.getuser", return_value="root"),
        patch("lsa.env_check.os.getgroups", return_value=[0]),
    ):
        result = check_non_root()
    assert result.status == "WARN"


def test_check_non_root_passes_for_regular_user() -> None:
    with (
        patch("lsa.env_check.os.geteuid", return_value=1000),
        patch("lsa.env_check.getpass.getuser", return_value="analyst"),
        patch("lsa.env_check.os.getgroups", return_value=[]),
    ):
        result = check_non_root()
    assert result.status == "PASS"


def test_check_runtime_passes_on_current_python() -> None:
    result = check_runtime()
    assert result.status == "PASS"


def test_check_readable_file_pass_and_missing(tmp_path: Path) -> None:
    sample = tmp_path / "auth.log"
    sample.write_text("2026-12-17T08:00:00Z host sshd[1]: test\n", encoding="utf-8")

    ok = check_readable_file("SSH Log", sample, "fix me")
    assert ok.status == "PASS"

    missing = check_readable_file("Audit Log", tmp_path / "missing.log", "install auditd")
    assert missing.status == "FAIL"
    assert missing.remediation == "install auditd"


def test_check_journald_parses_valid_json() -> None:
    payload = json.dumps({"__CURSOR": "s=abc;i=1", "MESSAGE": "ok"})
    fake_proc = subprocess.CompletedProcess(
        args=["journalctl"], returncode=0, stdout=payload + "\n", stderr=""
    )
    with patch("lsa.env_check.subprocess.run", return_value=fake_proc):
        result = check_journald()
    assert result.status == "PASS"


def test_check_journald_handles_permission_failure() -> None:
    fake_proc = subprocess.CompletedProcess(
        args=["journalctl"], returncode=1, stdout="", stderr="Permission denied"
    )
    with patch("lsa.env_check.subprocess.run", return_value=fake_proc):
        result = check_journald()
    assert result.status == "FAIL"


def test_cli_check_env_returns_1_on_failure(tmp_path: Path) -> None:
    cfg_file = tmp_path / "lsa.yaml"
    cfg_file.write_text(
        f"""
sources:
  ssh:
    enabled: true
    path: {tmp_path / "missing_auth.log"}
  journald:
    enabled: false
  auditd:
    enabled: false
""".strip(),
        encoding="utf-8",
    )

    exit_code = main(["check-env", "--config", str(cfg_file)])
    assert exit_code == 1


def test_cli_check_env_returns_0_when_all_pass(tmp_path: Path) -> None:
    auth_file = tmp_path / "auth.log"
    auth_file.write_text("line\n", encoding="utf-8")
    cfg_file = tmp_path / "lsa.yaml"
    cfg_file.write_text(
        f"""
sources:
  ssh:
    enabled: true
    path: {auth_file}
  journald:
    enabled: false
  auditd:
    enabled: false
""".strip(),
        encoding="utf-8",
    )

    fake_results = [
        CheckResult(name="Non-root", status="PASS", detail="ok"),
        CheckResult(name="SSH", status="PASS", detail="ok"),
    ]
    with patch("lsa.cli.run_environment_checks", return_value=fake_results):
        exit_code = main(["check-env", "--config", str(cfg_file)])
    assert exit_code == 0
