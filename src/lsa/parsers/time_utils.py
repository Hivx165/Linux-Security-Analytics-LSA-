"""Timestamp parsing and UTC ISO-8601 normalization helpers."""

from __future__ import annotations

from datetime import datetime, timezone, tzinfo

UTC_ISO_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def format_utc_iso(dt: datetime) -> str:
    """Format an aware datetime as canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.ffffffZ`)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime(UTC_ISO_FORMAT)


def parse_rfc3339_to_utc(value: str) -> str:
    """Parse an RFC 3339 / ISO-8601 timestamp string into canonical UTC ISO-8601."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Empty RFC 3339 timestamp.")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return format_utc_iso(dt)


def parse_syslog_timestamp_to_utc(
    value: str,
    *,
    default_year: int | None = None,
    local_tz: tzinfo | None = None,
) -> str:
    """Parse classic BSD syslog timestamp (`Dec 17 15:02:41`) into canonical UTC ISO-8601."""
    cleaned = " ".join(value.strip().split())
    if not cleaned:
        raise ValueError("Empty syslog timestamp.")

    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    tz = local_tz if local_tz is not None else datetime.now().astimezone().tzinfo
    if tz is None:
        tz = timezone.utc

    dt = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    return format_utc_iso(dt)


def parse_epoch_seconds_to_utc(value: str | float) -> str:
    """Parse Unix epoch seconds (with optional fractional ms) into canonical UTC ISO-8601."""
    seconds = float(value)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return format_utc_iso(dt)


def parse_epoch_micros_to_utc(value: str | int) -> str:
    """Parse Unix epoch microseconds (e.g. journald __REALTIME_TIMESTAMP) into UTC ISO-8601."""
    micros = int(value)
    seconds = micros / 1_000_000.0
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return format_utc_iso(dt)
