"""Unit tests for timestamp parsing and UTC ISO-8601 normalization."""

from __future__ import annotations

from datetime import timedelta, timezone

import pytest

from lsa.parsers.time_utils import (
    parse_epoch_micros_to_utc,
    parse_epoch_seconds_to_utc,
    parse_rfc3339_to_utc,
    parse_syslog_timestamp_to_utc,
)


def test_parse_rfc3339_converts_offset_to_utc() -> None:
    result = parse_rfc3339_to_utc("2026-12-17T15:02:41.413523+07:00")
    assert result == "2026-12-17T08:02:41.413523Z"


def test_parse_rfc3339_preserves_utc_z() -> None:
    result = parse_rfc3339_to_utc("2026-12-17T08:00:01.100000Z")
    assert result == "2026-12-17T08:00:01.100000Z"


def test_parse_syslog_timestamp_with_explicit_year_and_tz() -> None:
    tz_plus7 = timezone(timedelta(hours=7))
    result = parse_syslog_timestamp_to_utc(
        "Dec  5 15:30:00", default_year=2026, local_tz=tz_plus7
    )
    assert result == "2026-12-05T08:30:00.000000Z"


def test_parse_epoch_seconds_and_micros() -> None:
    assert parse_epoch_seconds_to_utc("0.500") == "1970-01-01T00:00:00.500000Z"
    assert parse_epoch_micros_to_utc("1000000") == "1970-01-01T00:00:01.000000Z"


def test_invalid_timestamps_raise_value_error() -> None:
    with pytest.raises(ValueError):
        parse_rfc3339_to_utc("not-a-timestamp")
    with pytest.raises(ValueError):
        parse_syslog_timestamp_to_utc("")
