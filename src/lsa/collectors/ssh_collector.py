"""Incremental and offline log collector for OpenSSH logs (/var/log/auth.log)."""

from __future__ import annotations

from pathlib import Path

from lsa.collectors.base import CollectorResult
from lsa.collectors.file_tailer import read_incremental_lines
from lsa.config import SSHSourceConfig
from lsa.models import Checkpoint, utc_now_iso
from lsa.parsers.ssh_parser import SSHParser


class SSHCollector:
    """Collect and normalize OpenSSH events from auth.log or offline files."""

    def __init__(
        self,
        config: SSHSourceConfig,
        parser: SSHParser | None = None,
    ) -> None:
        self.config = config
        self.parser = parser or SSHParser(identifiers=config.identifiers)

    @property
    def source_key(self) -> str:
        return f"ssh:{self.config.path}"

    def collect_live(self, checkpoint: Checkpoint | None = None) -> CollectorResult:
        """Read newly appended lines from the configured auth.log file."""
        batch = read_incremental_lines(
            self.config.path,
            checkpoint,
            include_partial_eof=False,
        )
        events = self.parser.parse_lines(batch.lines)
        new_cp = Checkpoint(
            source_key=self.source_key,
            inode=batch.inode,
            byte_offset=batch.new_offset,
            updated_at=utc_now_iso(),
        )
        return CollectorResult(
            source="ssh",
            events=events,
            lines_read=len(batch.lines),
            new_checkpoint=new_cp,
            rotated=batch.rotated,
        )

    def collect_file(self, file_path: Path) -> CollectorResult:
        """Read an entire offline SSH log file without altering live checkpoints."""
        batch = read_incremental_lines(
            file_path,
            checkpoint=None,
            include_partial_eof=True,
        )
        events = self.parser.parse_lines(batch.lines)
        return CollectorResult(
            source="ssh",
            events=events,
            lines_read=len(batch.lines),
            new_checkpoint=None,
            rotated=False,
        )
