"""SQLite database management and schema initialization for LSA."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import sqlite3

from lsa.models import utc_now_iso

SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    source TEXT NOT NULL,
    category TEXT NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    username TEXT,
    target_user TEXT,
    uid INTEGER,
    auid INTEGER,
    src_ip TEXT,
    src_port INTEGER,
    process_name TEXT,
    pid INTEGER,
    ppid INTEGER,
    command TEXT,
    target_path TEXT,
    audit_key TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    raw_log TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
    ON events (timestamp);

CREATE INDEX IF NOT EXISTS idx_events_type_time
    ON events (event_type, timestamp);

CREATE INDEX IF NOT EXISTS idx_events_src_ip_time
    ON events (src_ip, timestamp);

CREATE INDEX IF NOT EXISTS idx_events_user_time
    ON events (username, timestamp);

CREATE INDEX IF NOT EXISTS idx_events_source_time
    ON events (source, timestamp);

CREATE INDEX IF NOT EXISTS idx_events_audit_key_time
    ON events (audit_key, timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    engine_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    analyst_note TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_severity
    ON alerts (status, severity);

CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint_status
    ON alerts (fingerprint, status);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at
    ON alerts (created_at);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    PRIMARY KEY (alert_id, event_id),
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_events_event_id
    ON alert_events (event_id);

CREATE TABLE IF NOT EXISTS ingest_checkpoints (
    source_key TEXT PRIMARY KEY,
    inode INTEGER,
    byte_offset INTEGER,
    cursor TEXT,
    updated_at TEXT NOT NULL
);
"""


class Database:
    """Thin SQLite wrapper configuring WAL mode, foreign keys, and schema."""

    def __init__(self, db_path: Path | str) -> None:
        self.path = Path(db_path)

    def connect(self) -> sqlite3.Connection:
        """Open a configured SQLite connection."""
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(str(self.path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        if str(self.path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection that commits on success and rolls back on error."""
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> dict[str, object]:
        """Create tables and indexes idempotently and return DB metadata."""
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                """
                INSERT INTO schema_meta (key, value)
                VALUES ('schema_version', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (str(SCHEMA_VERSION),),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO schema_meta (key, value)
                VALUES ('initialized_at', ?)
                """,
                (utc_now_iso(),),
            )

            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            foreign_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
            tables = [
                row[0]
                for row in conn.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                    ORDER BY name
                    """
                ).fetchall()
            ]

        return {
            "path": str(self.path),
            "schema_version": SCHEMA_VERSION,
            "journal_mode": journal_mode,
            "foreign_keys": bool(foreign_keys),
            "tables": tables,
        }
