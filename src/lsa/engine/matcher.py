"""Shared field extraction, rule condition matching, and timestamp helpers."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
import re
from typing import Any

from lsa.models import Event


def parse_utc_iso(timestamp: str) -> datetime:
    """Parse canonical UTC ISO-8601 timestamp string into an aware UTC datetime."""
    dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_event_field(event: Event, field_path: str) -> Any:
    """Resolve a top-level Event attribute or `metadata.<key>` field safely."""
    if field_path.startswith("metadata."):
        meta_key = field_path.split(".", 1)[1]
        return event.metadata.get(meta_key)
    return getattr(event, field_path, None)


def _match_operator_dict(actual: Any, spec: dict[str, Any]) -> bool:
    for op, expected in spec.items():
        if op == "exists":
            has_value = actual is not None and actual != ""
            if bool(expected) != has_value:
                return False
        elif op == "equals":
            if actual != expected:
                return False
        elif op == "not_equals":
            if actual == expected:
                return False
        elif op == "in":
            if not isinstance(expected, list) or actual not in expected:
                return False
        elif op == "not_in":
            if not isinstance(expected, list) or actual in expected:
                return False
        elif op == "contains":
            if not isinstance(actual, str) or str(expected) not in actual:
                return False
        elif op == "startswith":
            if not isinstance(actual, str) or not actual.startswith(str(expected)):
                return False
        elif op == "regex":
            if not isinstance(actual, str) or re.search(str(expected), actual) is None:
                return False
        else:
            raise ValueError(f"Unsupported rule match operator: {op!r}")
    return True


def matches_condition(event: Event, condition: dict[str, Any]) -> bool:
    """Evaluate a YAML match dictionary against an Event (AND across fields)."""
    for field_path, expected in condition.items():
        actual = get_event_field(event, field_path)
        if isinstance(expected, dict):
            if not _match_operator_dict(actual, expected):
                return False
        elif isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def matches_rule_filter(
    event: Event,
    match: dict[str, Any],
    exclude: Sequence[dict[str, Any]] = (),
) -> bool:
    """Return True if `event` satisfies `match` and does not match any `exclude` block."""
    if not matches_condition(event, match):
        return False
    for exc_block in exclude:
        if exc_block and matches_condition(event, exc_block):
            return False
    return True
