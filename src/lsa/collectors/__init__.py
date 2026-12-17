"""Log collectors and ingestion orchestration for SSH, Journald, and Auditd."""

from lsa.collectors.auditd_collector import AuditdCollector
from lsa.collectors.base import CollectionStats, CollectorResult
from lsa.collectors.file_tailer import FileReadBatch, read_incremental_lines
from lsa.collectors.journald_collector import JournaldCollector
from lsa.collectors.service import IngestionService
from lsa.collectors.ssh_collector import SSHCollector

__all__ = [
    "AuditdCollector",
    "CollectionStats",
    "CollectorResult",
    "FileReadBatch",
    "IngestionService",
    "JournaldCollector",
    "SSHCollector",
    "read_incremental_lines",
]
