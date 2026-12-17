"""Cursor-based live and offline collector for systemd-journald JSON entries."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from lsa.collectors.base import CollectorResult
from lsa.config import JournaldSourceConfig
from lsa.models import Checkpoint, Event, utc_now_iso
from lsa.parsers.base import clean_log_line
from lsa.parsers.journald_parser import JournaldParser


class JournaldCollector:
    """Collect structured JSON log entries from `journalctl` using cursor checkpoints."""

    source_key = "journald:system"

    def __init__(
        self,
        config: JournaldSourceConfig,
        parser: JournaldParser | None = None,
    ) -> None:
        self.config = config
        self.parser = parser or JournaldParser(
            exclude_identifiers=config.exclude_identifiers
        )

    def build_command(
        self,
        checkpoint: Checkpoint | None = None,
        *,
        since: str | None = None,
        max_entries: int = 5000,
    ) -> list[str]:
        """Build a safe argument list for `journalctl` (never uses shell=True)."""
        cmd = ["journalctl", "-o", "json", "--no-pager"]
        if checkpoint is not None and checkpoint.cursor:
            cmd.append(f"--after-cursor={checkpoint.cursor}")
        elif since:
            cmd.append(f"--since={since}")
        else:
            cmd.extend(["-n", str(max_entries)])
        return cmd

    def collect_live(
        self,
        checkpoint: Checkpoint | None = None,
        *,
        since: str | None = None,
        max_entries: int = 5000,
        timeout: int = 30,
    ) -> CollectorResult:
        """Query journald incrementally and advance cursor past all inspected entries."""
        cmd = self.build_command(checkpoint, since=since, max_entries=max_entries)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
            raise RuntimeError(f"journalctl failed: {err}")

        events: list[Event] = []
        lines_read = 0
        last_cursor: str | None = checkpoint.cursor if checkpoint else None

        for raw_line in proc.stdout.split("\n"):
            cleaned = clean_log_line(raw_line)
            if not cleaned:
                continue
            lines_read += 1

            try:
                entry = json.loads(cleaned)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue

            cursor_val = entry.get("__CURSOR")
            if isinstance(cursor_val, str) and cursor_val:
                last_cursor = cursor_val

            event = self.parser.parse_entry(entry, raw_line=cleaned)
            if event is not None:
                events.append(event)

        new_cp = (
            Checkpoint(
                source_key=self.source_key,
                cursor=last_cursor,
                updated_at=utc_now_iso(),
            )
            if last_cursor is not None
            else None
        )

        return CollectorResult(
            source="journald",
            events=events,
            lines_read=lines_read,
            new_checkpoint=new_cp,
            rotated=False,
        )

    def collect_file(self, file_path: Path) -> CollectorResult:
        """Read an offline NDJSON file of journald entries without altering checkpoints."""
        events: list[Event] = []
        lines_read = 0
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                cleaned = clean_log_line(line)
                if not cleaned:
                    continue
                lines_read += 1
                event = self.parser.parse_line(cleaned)
                if event is not None:
                    events.append(event)

        return CollectorResult(
            source="journald",
            events=events,
            lines_read=lines_read,
            new_checkpoint=None,
            rotated=False,
        )
