"""Repository for storing, deduplicating, and investigating alerts."""

from __future__ import annotations

from collections.abc import Iterable
import json
import sqlite3
from typing import Any

from lsa.models import VALID_ALERT_STATUSES, Alert, Event, utc_now_iso
from lsa.storage.database import Database
from lsa.storage.event_repo import row_to_event


def _row_to_alert(row: sqlite3.Row) -> Alert:
    raw_details = row["details_json"]
    details = json.loads(raw_details) if raw_details else {}
    return Alert(
        id=row["id"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        engine_type=row["engine_type"],
        severity=row["severity"],
        status=row["status"],
        entity_type=row["entity_type"],
        entity_value=row["entity_value"],
        mitre_tactic=row["mitre_tactic"],
        mitre_technique=row["mitre_technique"],
        summary=row["summary"],
        details=details,
        fingerprint=row["fingerprint"],
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        event_count=row["event_count"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        analyst_note=row["analyst_note"],
    )


class AlertRepository:
    """Data-access layer for `alerts` and `alert_events`."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, alert: Alert, event_ids: Iterable[int] = ()) -> int:
        """Persist a new alert and link its evidence event IDs atomically."""
        unique_ids = list(dict.fromkeys(event_ids))
        event_count = len(unique_ids) if unique_ids else alert.event_count

        with self.db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    rule_id, rule_name, engine_type, severity, status,
                    entity_type, entity_value, mitre_tactic, mitre_technique,
                    summary, details_json, fingerprint, first_seen, last_seen,
                    event_count, created_at, updated_at, analyst_note
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?
                )
                """,
                (
                    alert.rule_id,
                    alert.rule_name,
                    alert.engine_type,
                    alert.severity,
                    alert.status,
                    alert.entity_type,
                    alert.entity_value,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.summary,
                    json.dumps(alert.details, sort_keys=True, ensure_ascii=False),
                    alert.fingerprint,
                    alert.first_seen,
                    alert.last_seen,
                    event_count,
                    alert.created_at,
                    alert.updated_at,
                    alert.analyst_note,
                ),
            )
            alert_id = int(cursor.lastrowid)

            if unique_ids:
                conn.executemany(
                    "INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)",
                    [(alert_id, event_id) for event_id in unique_ids],
                )

            return alert_id

    def find_open_by_fingerprint(self, fingerprint: str) -> Alert | None:
        """Find the latest open alert matching a deduplication fingerprint."""
        conn = self.db.connect()
        try:
            row = conn.execute(
                """
                SELECT * FROM alerts
                WHERE fingerprint = ? AND status = 'open'
                ORDER BY id DESC
                LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
            return _row_to_alert(row) if row is not None else None
        finally:
            conn.close()

    def update_occurrence(
        self,
        alert_id: int,
        *,
        last_seen: str,
        event_ids: Iterable[int] = (),
        summary: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> bool:
        """Attach additional evidence events to an existing alert and refresh timestamps."""
        unique_ids = list(dict.fromkeys(event_ids))
        now = utc_now_iso()

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id, last_seen, summary, details_json, event_count FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            if existing is None:
                return False

            if unique_ids:
                conn.executemany(
                    "INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)",
                    [(alert_id, event_id) for event_id in unique_ids],
                )

            linked_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alert_events WHERE alert_id = ?",
                    (alert_id,),
                ).fetchone()["cnt"]
            )
            new_event_count = (
                linked_count if linked_count > 0 else int(existing["event_count"]) + 1
            )
            new_last_seen = max(str(existing["last_seen"]), last_seen)
            new_summary = summary if summary is not None else str(existing["summary"])
            new_details_json = (
                json.dumps(details, sort_keys=True, ensure_ascii=False)
                if details is not None
                else str(existing["details_json"])
            )

            conn.execute(
                """
                UPDATE alerts
                SET last_seen = ?,
                    event_count = ?,
                    summary = ?,
                    details_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_last_seen,
                    new_event_count,
                    new_summary,
                    new_details_json,
                    now,
                    alert_id,
                ),
            )
            return True

    def get_by_id(self, alert_id: int) -> Alert | None:
        """Fetch an alert by primary key."""
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            return _row_to_alert(row) if row is not None else None
        finally:
            conn.close()

    def get_evidence_events(self, alert_id: int) -> list[Event]:
        """Return all normalized events linked to an alert in chronological order."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                """
                SELECT e.*
                FROM events AS e
                INNER JOIN alert_events AS ae ON ae.event_id = e.id
                WHERE ae.alert_id = ?
                ORDER BY e.timestamp ASC, e.id ASC
                """,
                (alert_id,),
            ).fetchall()
            return [row_to_event(row) for row in rows]
        finally:
            conn.close()

    def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        engine_type: str | None = None,
        rule_id: str | None = None,
        limit: int = 100,
    ) -> list[Alert]:
        """List alerts with optional filters, newest first."""
        if limit < 1:
            raise ValueError("limit must be >= 1")

        clauses: list[str] = []
        params: list[Any] = []

        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if engine_type is not None:
            clauses.append("engine_type = ?")
            params.append(engine_type)
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY last_seen DESC, id DESC LIMIT ?"
        params.append(limit)

        conn = self.db.connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [_row_to_alert(row) for row in rows]
        finally:
            conn.close()

    def update_status(
        self,
        alert_id: int,
        status: str,
        *,
        analyst_note: str | None = None,
    ) -> bool:
        """Update triage status and optional analyst note for an alert."""
        if status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status!r}")

        with self.db.transaction() as conn:
            if analyst_note is None:
                cursor = conn.execute(
                    "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
                    (status, utc_now_iso(), alert_id),
                )
            else:
                cursor = conn.execute(
                    "UPDATE alerts SET status = ?, analyst_note = ?, updated_at = ? WHERE id = ?",
                    (status, analyst_note, utc_now_iso(), alert_id),
                )
            return cursor.rowcount > 0

    def count_by_severity(self) -> dict[str, int]:
        """Return total alert count grouped by severity."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity ORDER BY severity"
            ).fetchall()
            return {str(row["severity"]): int(row["cnt"]) for row in rows}
        finally:
            conn.close()

    def count_by_status(self) -> dict[str, int]:
        """Return total alert count grouped by triage status."""
        conn = self.db.connect()
        try:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status ORDER BY status"
            ).fetchall()
            return {str(row["status"]): int(row["cnt"]) for row in rows}
        finally:
            conn.close()
