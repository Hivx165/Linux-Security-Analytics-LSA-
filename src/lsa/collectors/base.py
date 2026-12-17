"""Shared dataclasses for log collection results and ingestion statistics."""

from __future__ import annotations

from dataclasses import dataclass, field

from lsa.models import Checkpoint, Event


@dataclass
class CollectorResult:
    """Output produced by a single collector run before DB persistence."""

    source: str
    events: list[Event] = field(default_factory=list)
    lines_read: int = 0
    new_checkpoint: Checkpoint | None = None
    rotated: bool = False


@dataclass
class CollectionStats:
    """Summary metrics for one source after persistence."""

    source: str
    lines_read: int = 0
    events_parsed: int = 0
    events_inserted: int = 0
    events_skipped: int = 0
    rotated: bool = False
    error: str | None = None
