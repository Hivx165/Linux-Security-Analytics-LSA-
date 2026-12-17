"""Configuration loading and defaults for Linux Security Analytics (LSA)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_SSH_IDENTIFIERS = ("sshd", "sshd-session", "sshd-auth")


@dataclass(frozen=True)
class SSHSourceConfig:
    enabled: bool = True
    path: Path = Path("/var/log/auth.log")
    identifiers: tuple[str, ...] = DEFAULT_SSH_IDENTIFIERS


@dataclass(frozen=True)
class JournaldSourceConfig:
    enabled: bool = True
    exclude_identifiers: tuple[str, ...] = DEFAULT_SSH_IDENTIFIERS


@dataclass(frozen=True)
class AuditdSourceConfig:
    enabled: bool = True
    path: Path = Path("/var/log/audit/audit.log")


@dataclass(frozen=True)
class SourcesConfig:
    ssh: SSHSourceConfig = field(default_factory=SSHSourceConfig)
    journald: JournaldSourceConfig = field(default_factory=JournaldSourceConfig)
    auditd: AuditdSourceConfig = field(default_factory=AuditdSourceConfig)


@dataclass(frozen=True)
class RulesConfig:
    detection_dir: Path = Path("rules/detection")
    correlation_dir: Path = Path("rules/correlation")


@dataclass(frozen=True)
class DatabaseConfig:
    path: Path = Path("data/lsa.db")


@dataclass(frozen=True)
class AppConfig:
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    sources: SourcesConfig = field(default_factory=SourcesConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)


def _as_str_tuple(value: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("Expected a list of strings in configuration.")
    return tuple(value)


def load_config(config_path: Path | str | None = None) -> AppConfig:
    """Load configuration from YAML, falling back to safe defaults when omitted."""
    if config_path is None:
        default_local = Path("config/lsa.yaml")
        if not default_local.exists():
            return AppConfig()
        path = default_local
    else:
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}

    if not isinstance(raw, dict):
        raise ValueError(f"Configuration root must be a YAML mapping: {path}")

    db_section = raw.get("database") or {}
    sources_section = raw.get("sources") or {}
    ssh_section = sources_section.get("ssh") or {}
    journald_section = sources_section.get("journald") or {}
    auditd_section = sources_section.get("auditd") or {}
    rules_section = raw.get("rules") or {}

    return AppConfig(
        database=DatabaseConfig(
            path=Path(db_section.get("path", "data/lsa.db")),
        ),
        sources=SourcesConfig(
            ssh=SSHSourceConfig(
                enabled=bool(ssh_section.get("enabled", True)),
                path=Path(ssh_section.get("path", "/var/log/auth.log")),
                identifiers=_as_str_tuple(
                    ssh_section.get("identifiers"), DEFAULT_SSH_IDENTIFIERS
                ),
            ),
            journald=JournaldSourceConfig(
                enabled=bool(journald_section.get("enabled", True)),
                exclude_identifiers=_as_str_tuple(
                    journald_section.get("exclude_identifiers"),
                    DEFAULT_SSH_IDENTIFIERS,
                ),
            ),
            auditd=AuditdSourceConfig(
                enabled=bool(auditd_section.get("enabled", True)),
                path=Path(auditd_section.get("path", "/var/log/audit/audit.log")),
            ),
        ),
        rules=RulesConfig(
            detection_dir=Path(rules_section.get("detection_dir", "rules/detection")),
            correlation_dir=Path(
                rules_section.get("correlation_dir", "rules/correlation")
            ),
        ),
    )
