"""Repository for tracking incremental log ingestion checkpoints."""

from __future__ import annotations

import sqlite3

from lsa.models import Checkpoint, utc_now_iso
from lsa.storage.database import Database


def _row_to_checkpoint(row: sqlite3.Row) -> Checkpoint:
    return Checkpoint(
        source_key=row["source_key"],
        inode=row["inode"],
        byte_offset=row["byte_offset"],
        cursor=row["cursor"],
        updated_at=row["updated_at"],
    )


class CheckpointRepository:
    """Data-access layer for the `ingest_checkpoints` table."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, source_key: str) -> Checkpoint | None:
        """Retrieve checkpoint state for a source key."""
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM ingest_checkpoints WHERE source_key = ?",
                (source_key,),
            ).fetchone()
            return _row_to_checkpoint(row) if row is not None else None
        finally:
            conn.close()

    def upsert(self, checkpoint: Checkpoint) -> None:
        """Create or update a source checkpoint atomically."""
        updated_at = checkpoint.updated_at or utc_now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ingest_checkpoints (
                    source_key, inode, byte_offset, cursor, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_key) DO UPDATE SET
                    inode = excluded.inode,
                    byte_offset = excluded.byte_offset,
                    cursor = excluded.cursor,
                    updated_at = excluded.updated_at
                """,
                (
                    checkpoint.source_key,
                    checkpoint.inode,
                    checkpoint.byte_offset,
                    checkpoint.cursor,
                    updated_at,
                ),
            )

    def delete(self, source_key: str) -> bool:
        """Remove a saved checkpoint (useful for full re-ingestion)."""
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM ingest_checkpoints WHERE source_key = ?",
                (source_key,),
            )
            return cursor.rowcount > 0

    def list_all(self) -> list[Checkpoint]:
        """List all persisted checkpoints ordered by source_key."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                "SELECT * FROM ingest_checkpoints ORDER BY source_key ASC"
            ).fetchall()
            return [_row_to_checkpoint(row) for row in rows]
        finally:
            conn.close()
