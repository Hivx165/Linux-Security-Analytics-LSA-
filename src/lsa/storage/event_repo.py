"""Repository for storing and querying normalized security events."""

from __future__ import annotations

from collections.abc import Iterable
import json
import sqlite3
from typing import Any

from lsa.models import Event
from lsa.storage.database import Database

_INSERT_EVENT_SQL = """
INSERT OR IGNORE INTO events (
    timestamp, ingested_at, source, category, event_type, outcome, severity,
    host, username, target_user, uid, auid, src_ip, src_port,
    process_name, pid, ppid, command, target_path, audit_key,
    metadata_json, raw_log, event_hash
) VALUES (
    ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?
)
"""


def row_to_event(row: sqlite3.Row) -> Event:
    """Convert a SQLite row into an Event domain object."""
    raw_meta = row["metadata_json"]
    metadata = json.loads(raw_meta) if raw_meta else {}
    return Event(
        id=row["id"],
        timestamp=row["timestamp"],
        ingested_at=row["ingested_at"],
        source=row["source"],
        category=row["category"],
        event_type=row["event_type"],
        outcome=row["outcome"],
        severity=row["severity"],
        host=row["host"],
        username=row["username"],
        target_user=row["target_user"],
        uid=row["uid"],
        auid=row["auid"],
        src_ip=row["src_ip"],
        src_port=row["src_port"],
        process_name=row["process_name"],
        pid=row["pid"],
        ppid=row["ppid"],
        command=row["command"],
        target_path=row["target_path"],
        audit_key=row["audit_key"],
        metadata=metadata,
        raw_log=row["raw_log"],
        event_hash=row["event_hash"],
    )


def _event_params(event: Event) -> tuple[Any, ...]:
    return (
        event.timestamp,
        event.ingested_at,
        event.source,
        event.category,
        event.event_type,
        event.outcome,
        event.severity,
        event.host,
        event.username,
        event.target_user,
        event.uid,
        event.auid,
        event.src_ip,
        event.src_port,
        event.process_name,
        event.pid,
        event.ppid,
        event.command,
        event.target_path,
        event.audit_key,
        json.dumps(event.metadata, sort_keys=True, ensure_ascii=False),
        event.raw_log,
        event.event_hash,
    )


class EventRepository:
    """Data-access layer for the `events` table."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def insert(self, event: Event) -> int | None:
        """Insert a single event; return its ID or None if duplicate event_hash."""
        with self.db.transaction() as conn:
            cursor = conn.execute(_INSERT_EVENT_SQL, _event_params(event))
            if cursor.rowcount == 0:
                return None
            return int(cursor.lastrowid)

    def insert_many(self, events: Iterable[Event]) -> tuple[int, int]:
        """Insert multiple events in one transaction.

        Returns:
            Tuple of (inserted_count, skipped_duplicate_count).
        """
        inserted = 0
        skipped = 0
        with self.db.transaction() as conn:
            for event in events:
                cursor = conn.execute(_INSERT_EVENT_SQL, _event_params(event))
                if cursor.rowcount == 1:
                    inserted += 1
                else:
                    skipped += 1
        return inserted, skipped

    def get_by_id(self, event_id: int) -> Event | None:
        """Fetch one event by primary key."""
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()
            return row_to_event(row) if row is not None else None
        finally:
            conn.close()

    def query(
        self,
        *,
        source: str | None = None,
        category: str | None = None,
        event_type: str | None = None,
        outcome: str | None = None,
        username: str | None = None,
        src_ip: str | None = None,
        audit_key: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[Event]:
        """Query events with optional parameterized filters."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        clauses: list[str] = []
        params: list[Any] = []

        if source is not None:
            clauses.append("source = ?")
            params.append(source)
        if category is not None:
            clauses.append("category = ?")
            params.append(category)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome)
        if username is not None:
            clauses.append("username = ?")
            params.append(username)
        if src_ip is not None:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if audit_key is not None:
            clauses.append("audit_key = ?")
            params.append(audit_key)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(until)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_dir = "ASC" if ascending else "DESC"
        sql = (
            f"SELECT * FROM events {where_sql} "
            f"ORDER BY timestamp {order_dir}, id {order_dir} "
            f"LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])

        conn = self.db.connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [row_to_event(row) for row in rows]
        finally:
            conn.close()

    def count_by_source(self) -> dict[str, int]:
        """Return total stored event count grouped by source."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM events GROUP BY source ORDER BY source"
            ).fetchall()
            return {str(row["source"]): int(row["cnt"]) for row in rows}
        finally:
            conn.close()

    def total_count(self) -> int:
        """Return total number of stored events."""
        conn = self.db.connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
            return int(row["cnt"])
        finally:
            conn.close()

    def top_src_ips(self, limit: int = 5) -> list[tuple[str, int]]:
        """Return top source IPs ordered by event count descending."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                """
                SELECT src_ip, COUNT(*) AS cnt
                FROM events
                WHERE src_ip IS NOT NULL AND src_ip != ''
                GROUP BY src_ip
                ORDER BY cnt DESC, src_ip ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [(str(row["src_ip"]), int(row["cnt"])) for row in rows]
        finally:
            conn.close()

    def top_usernames(self, limit: int = 5) -> list[tuple[str, int]]:
        """Return top usernames ordered by event count descending."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                """
                SELECT username, COUNT(*) AS cnt
                FROM events
                WHERE username IS NOT NULL AND username != ''
                GROUP BY username
                ORDER BY cnt DESC, username ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [(str(row["username"]), int(row["cnt"])) for row in rows]
        finally:
            conn.close()
