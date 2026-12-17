"""Cross-event and cross-source sequence Correlation Engine."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from lsa.engine.detection import DetectionFinding, compute_fingerprint
from lsa.engine.matcher import get_event_field, matches_rule_filter, parse_utc_iso
from lsa.engine.rule_loader import CorrelationRule, CorrelationStep
from lsa.models import Event


class _SafeFormatDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "unknown"


def _event_identity(ev: Event) -> tuple[int | None, str]:
    return (ev.id, ev.event_hash)


def _render_correlation_summary(
    rule: CorrelationRule,
    *,
    entity_value: str,
    step_counts: dict[str, int],
    sources: list[str],
    total_events: int,
) -> str:
    step_summary = " -> ".join(f"{name}({cnt})" for name, cnt in step_counts.items())
    if rule.summary_template:
        ctx = _SafeFormatDict(
            rule_id=rule.id,
            rule_name=rule.name,
            entity=entity_value,
            step_counts=step_summary,
            sources=", ".join(sources),
            count=total_events,
            window_seconds=rule.window_seconds,
        )
        return rule.summary_template.format_map(ctx)
    return (
        f"{rule.name} for {rule.entity_type}={entity_value}: "
        f"{step_summary} across [{', '.join(sources)}] within {rule.window_seconds}s"
    )


class CorrelationEngine:
    """Link ordered multi-step security events sharing a common entity within a time window."""

    def __init__(self, rules: Sequence[CorrelationRule]) -> None:
        self.rules = [rule for rule in rules if rule.enabled]

    def evaluate(self, events: Sequence[Event]) -> list[DetectionFinding]:
        """Evaluate all enabled correlation rules against normalized events."""
        ordered = sorted(events, key=lambda e: (e.timestamp, e.id or 0))
        findings: list[DetectionFinding] = []

        for rule in self.rules:
            findings.extend(self._evaluate_rule(rule, ordered))

        findings.sort(key=lambda f: (f.first_seen, f.rule_id, f.entity_value))
        return findings

    def _evaluate_rule(
        self, rule: CorrelationRule, ordered: Sequence[Event]
    ) -> list[DetectionFinding]:
        num_steps = len(rule.steps)
        # step_idx -> entity_value -> list[(datetime, Event)]
        step_buckets: list[dict[str, list[tuple[datetime, Event]]]] = [
            {} for _ in range(num_steps)
        ]

        for ev in ordered:
            ev_dt: datetime | None = None
            for idx, step in enumerate(rule.steps):
                if not matches_rule_filter(ev, step.match, step.exclude):
                    continue
                join_field = step.join_field or rule.join_field
                raw_entity = get_event_field(ev, join_field)
                if raw_entity is None or not str(raw_entity).strip():
                    continue
                entity_val = str(raw_entity).strip()
                if ev_dt is None:
                    ev_dt = parse_utc_iso(ev.timestamp)
                step_buckets[idx].setdefault(entity_val, []).append((ev_dt, ev))

        # Only entities present in ALL steps can form a valid correlation chain
        common_entities = set(step_buckets[0].keys())
        for idx in range(1, num_steps):
            common_entities &= set(step_buckets[idx].keys())

        findings: list[DetectionFinding] = []
        window_delta = timedelta(seconds=rule.window_seconds)

        for entity_val in sorted(common_entities):
            findings.extend(
                self._correlate_entity(
                    rule,
                    entity_val,
                    [step_buckets[i][entity_val] for i in range(num_steps)],
                    window_delta,
                )
            )

        return findings

    def _correlate_entity(
        self,
        rule: CorrelationRule,
        entity_val: str,
        per_step_events: list[list[tuple[datetime, Event]]],
        window_delta: timedelta,
    ) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        step0 = rule.steps[0]
        s0_events = per_step_events[0]

        i = 0
        min_start_dt: datetime | None = None

        while i < len(s0_events):
            anchor_dt, _ = s0_events[i]
            if min_start_dt is not None and anchor_dt <= min_start_dt:
                i += 1
                continue

            window_end = anchor_dt + window_delta

            # Gather step 0 events within [anchor_dt, window_end]
            s0_in_window: list[tuple[datetime, Event]] = []
            j = i
            while j < len(s0_events) and s0_events[j][0] <= window_end:
                s0_in_window.append(s0_events[j])
                j += 1

            if len(s0_in_window) < step0.min_count:
                i += 1
                continue

            # Earliest timestamp when step 0 has reached min_count
            s0_trigger_dt = s0_in_window[step0.min_count - 1][0]
            used_keys = {_event_identity(ev) for _, ev in s0_in_window[: step0.min_count]}

            # Try matching every subsequent step in chronological order inside window_end
            matched_steps: list[tuple[CorrelationStep, list[Event]]] = [
                (step0, [ev for _, ev in s0_in_window])
            ]
            prev_complete_dt = s0_trigger_dt
            chain_ok = True

            for step_idx in range(1, len(rule.steps)):
                step = rule.steps[step_idx]
                candidates = [
                    (dt, ev)
                    for dt, ev in per_step_events[step_idx]
                    if prev_complete_dt <= dt <= window_end
                    and _event_identity(ev) not in used_keys
                ]
                if len(candidates) < step.min_count:
                    chain_ok = False
                    break

                matched_steps.append((step, [ev for _, ev in candidates]))
                for _, ev in candidates:
                    used_keys.add(_event_identity(ev))
                prev_complete_dt = candidates[step.min_count - 1][0]

            if not chain_ok:
                i += 1
                continue

            # Trim step 0 events so we only include step 0 events at or before final step event
            all_chain_events: list[Event] = []
            seen_identities: set[tuple[int | None, str]] = set()
            last_step_dt = max(
                parse_utc_iso(ev.timestamp) for ev in matched_steps[-1][1]
            )

            step_counts: dict[str, int] = {}
            for idx_s, (step_obj, ev_list) in enumerate(matched_steps):
                filtered_list = (
                    [ev for ev in ev_list if parse_utc_iso(ev.timestamp) <= last_step_dt]
                    if idx_s == 0
                    else ev_list
                )
                step_counts[step_obj.name] = len(filtered_list)
                for ev in filtered_list:
                    ident = _event_identity(ev)
                    if ident not in seen_identities:
                        seen_identities.add(ident)
                        all_chain_events.append(ev)

            all_chain_events.sort(key=lambda e: (e.timestamp, e.id or 0))
            first_ev = all_chain_events[0]
            last_ev = all_chain_events[-1]
            sources = sorted({ev.source for ev in all_chain_events})
            event_ids = tuple(ev.id for ev in all_chain_events if ev.id is not None)
            span_seconds = round(
                (parse_utc_iso(last_ev.timestamp) - parse_utc_iso(first_ev.timestamp)).total_seconds(),
                3,
            )

            fp = compute_fingerprint(
                rule.id,
                rule.entity_type,
                entity_val,
                first_ev.timestamp,
                rule.window_seconds,
            )
            summary = _render_correlation_summary(
                rule,
                entity_value=entity_val,
                step_counts=step_counts,
                sources=sources,
                total_events=len(all_chain_events),
            )
            findings.append(
                DetectionFinding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    engine_type="correlation",
                    severity=rule.severity,
                    entity_type=rule.entity_type,
                    entity_value=entity_val,
                    summary=summary,
                    fingerprint=fp,
                    first_seen=first_ev.timestamp,
                    last_seen=last_ev.timestamp,
                    event_ids=event_ids,
                    events=tuple(all_chain_events),
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique=rule.mitre_technique,
                    details={
                        "rule_type": "correlation",
                        "window_seconds": rule.window_seconds,
                        "span_seconds": span_seconds,
                        "sources": sources,
                        "steps": step_counts,
                    },
                )
            )

            # Advance past this completed attack chain to avoid duplicate overlapping alerts
            min_start_dt = parse_utc_iso(last_ev.timestamp)
            i += 1

        return findings
