"""Ingestion service coordinating collectors, SQLite event storage, and checkpoints."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from lsa.collectors.auditd_collector import AuditdCollector
from lsa.collectors.base import CollectionStats, CollectorResult
from lsa.collectors.journald_collector import JournaldCollector
from lsa.collectors.ssh_collector import SSHCollector
from lsa.config import AppConfig
from lsa.storage import CheckpointRepository, Database, EventRepository


class IngestionService:
    """High-level facade for live incremental and offline file log ingestion."""

    def __init__(self, config: AppConfig, db: Database) -> None:
        self.config = config
        self.db = db
        self.event_repo = EventRepository(db)
        self.checkpoint_repo = CheckpointRepository(db)

        self.ssh_collector = SSHCollector(config.sources.ssh)
        self.journald_collector = JournaldCollector(config.sources.journald)
        self.auditd_collector = AuditdCollector(config.sources.auditd)

    def ingest_live(
        self,
        *,
        sources: Sequence[str] | None = None,
        journald_since: str | None = None,
        journald_limit: int = 5000,
    ) -> list[CollectionStats]:
        """Collect newly appended logs from enabled live sources and persist them."""
        requested = set(sources) if sources is not None else {"ssh", "journald", "auditd"}
        stats_list: list[CollectionStats] = []

        if "ssh" in requested and self.config.sources.ssh.enabled:
            stats_list.append(self._run_live_source("ssh", self.ssh_collector.source_key, self.ssh_collector.collect_live))

        if "journald" in requested and self.config.sources.journald.enabled:
            stats_list.append(
                self._run_live_source(
                    "journald",
                    self.journald_collector.source_key,
                    lambda cp: self.journald_collector.collect_live(
                        cp, since=journald_since, max_entries=journald_limit
                    ),
                )
            )

        if "auditd" in requested and self.config.sources.auditd.enabled:
            stats_list.append(
                self._run_live_source(
                    "auditd",
                    self.auditd_collector.source_key,
                    self.auditd_collector.collect_live,
                )
            )

        return stats_list

    def ingest_file(self, source: str, file_path: Path) -> CollectionStats:
        """Ingest an offline log file into SQLite without modifying live checkpoints."""
        if not file_path.exists():
            return CollectionStats(source=source, error=f"File not found: {file_path}")

        try:
            if source == "ssh":
                result = self.ssh_collector.collect_file(file_path)
            elif source == "journald":
                result = self.journald_collector.collect_file(file_path)
            elif source == "auditd":
                result = self.auditd_collector.collect_file(file_path)
            else:
                raise ValueError(f"Unsupported source: {source!r}")
        except (OSError, ValueError, RuntimeError) as exc:
            return CollectionStats(source=source, error=str(exc))

        return self._persist_result(result, save_checkpoint=False)

    def _run_live_source(self, source: str, source_key: str, fn) -> CollectionStats:
        checkpoint = self.checkpoint_repo.get(source_key)
        try:
            result = fn(checkpoint)
        except (OSError, RuntimeError, ValueError) as exc:
            return CollectionStats(source=source, error=str(exc))

        return self._persist_result(result, save_checkpoint=True)

    def _persist_result(
        self,
        result: CollectorResult,
        *,
        save_checkpoint: bool,
    ) -> CollectionStats:
        inserted, skipped = self.event_repo.insert_many(result.events)
        if save_checkpoint and result.new_checkpoint is not None:
            self.checkpoint_repo.upsert(result.new_checkpoint)

        return CollectionStats(
            source=result.source,
            lines_read=result.lines_read,
            events_parsed=len(result.events),
            events_inserted=inserted,
            events_skipped=skipped,
            rotated=result.rotated,
        )
