"""Shared parsing utilities."""

from __future__ import annotations


def clean_log_line(line: str) -> str:
    """Strip trailing newlines and remove stray NUL bytes safely."""
    return line.replace("\x00", "").rstrip("\r\n")
