"""Rule-based Detection Engine supporting single-event, threshold, and distinct-threshold rules."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
from typing import Any

from lsa.engine.matcher import get_event_field, matches_rule_filter, parse_utc_iso
from lsa.engine.rule_loader import DetectionRule
from lsa.models import Event


@dataclass(frozen=True)
class DetectionFinding:
    """Normalized detection output produced before AlertManager persistence/dedup."""

    rule_id: str
    rule_name: str
    severity: str
    entity_type: str
    entity_value: str
    summary: str
    fingerprint: str
    first_seen: str
    last_seen: str
    event_ids: tuple[int, ...] = ()
    events: tuple[Event, ...] = ()
    engine_type: str = "detection"
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def compute_fingerprint(
    rule_id: str,
    entity_type: str,
    entity_value: str,
    first_seen: str,
    bucket_seconds: int,
) -> str:
    """Compute a stable deduplication fingerprint anchored to a deterministic UTC time bucket."""
    dt = parse_utc_iso(first_seen)
    epoch = int(dt.timestamp())
    bucket = epoch // max(bucket_seconds, 1)
    payload = f"{rule_id}\x00{entity_type}\x00{entity_value}\x00{bucket}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _resolve_entity_value(event: Event, primary_field: str) -> str:
    """Extract the primary entity value with sensible fallbacks for sparse records."""
    primary = get_event_field(event, primary_field)
    if primary is not None and str(primary).strip():
        return str(primary).strip()

    for fallback in ("src_ip", "username", "target_user", "target_path", "process_name", "host"):
        val = get_event_field(event, fallback)
        if val is not None and str(val).strip():
            return str(val).strip()
    return "unknown"


class _SafeFormatDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "unknown"


def _render_summary(
    rule: DetectionRule,
    *,
    entity_value: str,
    count: int,
    distinct_count: int | None = None,
    sample_event: Event | None = None,
) -> str:
    if rule.summary_template:
        ctx = _SafeFormatDict(
            rule_id=rule.id,
            rule_name=rule.name,
            entity=entity_value,
            count=count,
            distinct_count=distinct_count if distinct_count is not None else count,
            window_seconds=rule.window_seconds or 0,
            username=(sample_event.username if sample_event and sample_event.username else "unknown"),
            target_user=(
                sample_event.target_user
                if sample_event and sample_event.target_user
                else "unknown"
            ),
            src_ip=(sample_event.src_ip if sample_event and sample_event.src_ip else "unknown"),
            target_path=(
                sample_event.target_path
                if sample_event and sample_event.target_path
                else "unknown"
            ),
            command=(sample_event.command if sample_event and sample_event.command else "unknown"),
        )
        return rule.summary_template.format_map(ctx)

    if rule.rule_type == "single":
        return f"{rule.name} detected for {rule.entity_type}={entity_value}"
    if rule.rule_type == "distinct_threshold":
        return (
            f"{rule.name}: {distinct_count} distinct {rule.distinct_field} values "
            f"for {rule.entity_type}={entity_value} within {rule.window_seconds}s"
        )
    return (
        f"{rule.name}: {count} matching events for {rule.entity_type}={entity_value} "
        f"within {rule.window_seconds}s"
    )


class DetectionEngine:
    """Evaluate enabled YAML DetectionRules against a sequence of normalized Events."""

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self.rules = [rule for rule in rules if rule.enabled]

    def evaluate(self, events: Sequence[Event]) -> list[DetectionFinding]:
        """Run all enabled detection rules on chronologically ordered events."""
        ordered = sorted(events, key=lambda e: (e.timestamp, e.id or 0))
        findings: list[DetectionFinding] = []

        for rule in self.rules:
            if rule.rule_type == "single":
                findings.extend(self._eval_single(rule, ordered))
            elif rule.rule_type == "threshold":
                findings.extend(self._eval_threshold(rule, ordered, distinct=False))
            elif rule.rule_type == "distinct_threshold":
                findings.extend(self._eval_threshold(rule, ordered, distinct=True))

        findings.sort(key=lambda f: (f.first_seen, f.rule_id, f.entity_value))
        return findings

    def _eval_single(
        self, rule: DetectionRule, ordered: Sequence[Event]
    ) -> list[DetectionFinding]:
        # Consolidate repeated single-event matches sharing the same dedup bucket
        grouped: dict[str, list[Event]] = {}
        order_keys: list[str] = []

        for event in ordered:
            if not matches_rule_filter(event, rule.match, rule.exclude):
                continue
            entity_value = _resolve_entity_value(event, rule.entity_field)
            fp = compute_fingerprint(
                rule.id,
                rule.entity_type,
                entity_value,
                event.timestamp,
                rule.dedup_window_seconds,
            )
            if fp not in grouped:
                grouped[fp] = []
                order_keys.append(fp)
            grouped[fp].append(event)

        findings: list[DetectionFinding] = []
        for fp in order_keys:
            ev_list = grouped[fp]
            first_ev = ev_list[0]
            last_ev = ev_list[-1]
            entity_value = _resolve_entity_value(first_ev, rule.entity_field)
            event_ids = tuple(e.id for e in ev_list if e.id is not None)
            summary = _render_summary(
                rule,
                entity_value=entity_value,
                count=len(ev_list),
                sample_event=first_ev,
            )
            details: dict[str, Any] = {
                "rule_type": rule.rule_type,
                "matched_events": len(ev_list),
            }
            if first_ev.command:
                details["command"] = first_ev.command
            if first_ev.target_path:
                details["target_path"] = first_ev.target_path
            if first_ev.audit_key:
                details["audit_key"] = first_ev.audit_key

            findings.append(
                DetectionFinding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    entity_type=rule.entity_type,
                    entity_value=entity_value,
                    summary=summary,
                    fingerprint=fp,
                    first_seen=first_ev.timestamp,
                    last_seen=last_ev.timestamp,
                    event_ids=event_ids,
                    events=tuple(ev_list),
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique=rule.mitre_technique,
                    details=details,
                )
            )
        return findings

    def _eval_threshold(
        self,
        rule: DetectionRule,
        ordered: Sequence[Event],
        *,
        distinct: bool,
    ) -> list[DetectionFinding]:
        assert rule.group_by is not None
        assert rule.threshold is not None
        assert rule.window_seconds is not None

        window_delta = timedelta(seconds=rule.window_seconds)
        buckets: dict[str, list[tuple[datetime, Event]]] = {}

        for event in ordered:
            if not matches_rule_filter(event, rule.match, rule.exclude):
                continue
            group_val = get_event_field(event, rule.group_by)
            if group_val is None or not str(group_val).strip():
                continue
            key = str(group_val).strip()
            buckets.setdefault(key, []).append((parse_utc_iso(event.timestamp), event))

        findings: list[DetectionFinding] = []
        for group_key, timed_events in buckets.items():
            window: deque[tuple[datetime, Event]] = deque()
            active_burst: list[Event] | None = None
            burst_last_dt: datetime | None = None

            for ev_dt, ev in timed_events:
                # If an active burst has gone quiet for longer than window_seconds, finalize it
                if (
                    active_burst is not None
                    and burst_last_dt is not None
                    and (ev_dt - burst_last_dt) > window_delta
                ):
                    findings.append(self._build_threshold_finding(rule, group_key, active_burst, distinct))
                    active_burst = None
                    burst_last_dt = None
                    window.clear()

                window.append((ev_dt, ev))
                while window and (ev_dt - window[0][0]) > window_delta:
                    window.popleft()

                if active_burst is not None:
                    active_burst.append(ev)
                    burst_last_dt = ev_dt
                    continue

                if self._window_meets_threshold(rule, window, distinct=distinct):
                    active_burst = [item[1] for item in window]
                    burst_last_dt = ev_dt

            if active_burst is not None:
                findings.append(self._build_threshold_finding(rule, group_key, active_burst, distinct))

        return findings

    @staticmethod
    def _window_meets_threshold(
        rule: DetectionRule,
        window: deque[tuple[datetime, Event]],
        *,
        distinct: bool,
    ) -> bool:
        assert rule.threshold is not None
        if not distinct:
            return len(window) >= rule.threshold

        assert rule.distinct_field is not None
        distinct_vals = {
            str(val).strip()
            for _, ev in window
            if (val := get_event_field(ev, rule.distinct_field)) is not None
            and str(val).strip()
        }
        return len(distinct_vals) >= rule.threshold

    @staticmethod
    def _build_threshold_finding(
        rule: DetectionRule,
        group_key: str,
        burst_events: list[Event],
        distinct: bool,
    ) -> DetectionFinding:
        assert rule.window_seconds is not None
        first_ev = burst_events[0]
        last_ev = burst_events[-1]
        event_ids = tuple(e.id for e in burst_events if e.id is not None)

        distinct_values: list[str] = []
        if distinct and rule.distinct_field:
            distinct_values = sorted(
                {
                    str(val).strip()
                    for ev in burst_events
                    if (val := get_event_field(ev, rule.distinct_field)) is not None
                    and str(val).strip()
                }
            )

        fp = compute_fingerprint(
            rule.id,
            rule.entity_type,
            group_key,
            first_ev.timestamp,
            rule.window_seconds,
        )
        summary = _render_summary(
            rule,
            entity_value=group_key,
            count=len(burst_events),
            distinct_count=len(distinct_values) if distinct else None,
            sample_event=first_ev,
        )
        details: dict[str, Any] = {
            "rule_type": rule.rule_type,
            "threshold": rule.threshold,
            "window_seconds": rule.window_seconds,
            "matched_events": len(burst_events),
        }
        if distinct:
            details["distinct_field"] = rule.distinct_field
            details["distinct_count"] = len(distinct_values)
            details["distinct_values"] = distinct_values

        return DetectionFinding(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            entity_type=rule.entity_type,
            entity_value=group_key,
            summary=summary,
            fingerprint=fp,
            first_seen=first_ev.timestamp,
            last_seen=last_ev.timestamp,
            event_ids=event_ids,
            events=tuple(burst_events),
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            details=details,
        )
