"""Stateful incremental file reader aware of logrotate (inode changes) and truncation."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from lsa.models import Checkpoint


@dataclass(frozen=True)
class FileReadBatch:
    """Batch of newly read lines and updated file position metadata."""

    lines: list[str]
    inode: int
    new_offset: int
    rotated: bool


def read_incremental_lines(
    path: Path,
    checkpoint: Checkpoint | None = None,
    *,
    include_partial_eof: bool = False,
) -> FileReadBatch:
    """Read complete lines appended to `path` since `checkpoint`.

    Uses binary mode so byte offsets remain exact regardless of UTF-8 multi-byte characters.
    Detects file rotation (inode change) and truncation (file size < saved offset).
    When `include_partial_eof` is False (live mode), an unterminated trailing line without
    a newline is left unread so the next poll reads it once the writer flushes it.
    """
    stat_info = os.stat(path)
    current_inode = stat_info.st_ino
    file_size = stat_info.st_size

    rotated = False
    start_offset = 0

    if checkpoint is not None:
        if checkpoint.inode is not None and checkpoint.inode != current_inode:
            rotated = True
            start_offset = 0
        elif checkpoint.byte_offset is not None and checkpoint.byte_offset > file_size:
            rotated = True
            start_offset = 0
        elif checkpoint.byte_offset is not None and checkpoint.byte_offset > 0:
            start_offset = checkpoint.byte_offset

    lines: list[str] = []
    offset = start_offset

    with path.open("rb") as handle:
        if start_offset > 0:
            handle.seek(start_offset)

        while True:
            pos_before = handle.tell()
            raw_bytes = handle.readline()
            if not raw_bytes:
                break

            if not raw_bytes.endswith(b"\n") and not include_partial_eof:
                offset = pos_before
                break

            lines.append(raw_bytes.decode("utf-8", errors="replace"))
            offset = handle.tell()

    return FileReadBatch(
        lines=lines,
        inode=current_inode,
        new_offset=offset,
        rotated=rotated,
    )
