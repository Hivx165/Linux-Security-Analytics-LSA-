"""YAML loader and validator for Detection (and future Correlation) rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from lsa.models import VALID_ALERT_SEVERITIES

VALID_DETECTION_RULE_TYPES = frozenset({"single", "threshold", "distinct_threshold"})
VALID_ENTITY_TYPES = frozenset({"ip", "user", "file", "host", "service"})


class RuleValidationError(ValueError):
    """Raised when a YAML rule definition fails structural or semantic validation."""


@dataclass(frozen=True)
class DetectionRule:
    """Validated rule definition loaded from `rules/detection/*.yaml`."""

    id: str
    name: str
    description: str
    severity: str
    rule_type: str
    match: dict[str, Any]
    entity_type: str
    entity_field: str
    enabled: bool = True
    exclude: tuple[dict[str, Any], ...] = ()
    group_by: str | None = None
    distinct_field: str | None = None
    threshold: int | None = None
    window_seconds: int | None = None
    dedup_window_seconds: int = 60
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    summary_template: str | None = None
    false_positives: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    source_file: Path | None = None


def _require_non_empty_str(data: dict[str, Any], key: str, path: Path) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RuleValidationError(f"{path}: required string field '{key}' is missing or empty.")
    return value.strip()


def _optional_str_tuple(data: dict[str, Any], key: str, path: Path) -> tuple[str, ...]:
    value = data.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise RuleValidationError(f"{path}: field '{key}' must be a list of strings.")
    return tuple(value)


def parse_detection_rule(raw: dict[str, Any], source_file: Path) -> DetectionRule:
    """Validate and construct a DetectionRule from a parsed YAML mapping."""
    if not isinstance(raw, dict):
        raise RuleValidationError(f"{source_file}: rule root must be a YAML mapping.")

    rule_id = _require_non_empty_str(raw, "id", source_file)
    name = _require_non_empty_str(raw, "name", source_file)
    description = str(raw.get("description") or "").strip()
    severity = _require_non_empty_str(raw, "severity", source_file).lower()
    if severity not in VALID_ALERT_SEVERITIES:
        raise RuleValidationError(
            f"{source_file}: invalid severity {severity!r}; expected one of {sorted(VALID_ALERT_SEVERITIES)}."
        )

    rule_type = _require_non_empty_str(raw, "type", source_file).lower()
    if rule_type not in VALID_DETECTION_RULE_TYPES:
        raise RuleValidationError(
            f"{source_file}: invalid type {rule_type!r}; expected one of {sorted(VALID_DETECTION_RULE_TYPES)}."
        )

    match = raw.get("match")
    if not isinstance(match, dict) or not match:
        raise RuleValidationError(f"{source_file}: 'match' must be a non-empty mapping.")

    exclude_raw = raw.get("exclude") or []
    if not isinstance(exclude_raw, list) or not all(isinstance(item, dict) for item in exclude_raw):
        raise RuleValidationError(f"{source_file}: 'exclude' must be a list of mappings.")

    entity_type = _require_non_empty_str(raw, "entity_type", source_file).lower()
    if entity_type not in VALID_ENTITY_TYPES:
        raise RuleValidationError(
            f"{source_file}: invalid entity_type {entity_type!r}; expected one of {sorted(VALID_ENTITY_TYPES)}."
        )
    entity_field = _require_non_empty_str(raw, "entity_field", source_file)

    group_by = raw.get("group_by")
    distinct_field = raw.get("distinct_field")
    threshold = raw.get("threshold")
    window_seconds = raw.get("window_seconds")
    dedup_window_seconds = int(raw.get("dedup_window_seconds", 60))
    if dedup_window_seconds < 1:
        raise RuleValidationError(f"{source_file}: 'dedup_window_seconds' must be >= 1.")

    if rule_type in {"threshold", "distinct_threshold"}:
        if not group_by:
            group_by = entity_field
        if not isinstance(group_by, str) or not group_by.strip():
            raise RuleValidationError(f"{source_file}: 'group_by' must be a non-empty string.")
        if not isinstance(threshold, int) or threshold < 2:
            raise RuleValidationError(f"{source_file}: 'threshold' must be an integer >= 2.")
        if not isinstance(window_seconds, int) or window_seconds < 1:
            raise RuleValidationError(f"{source_file}: 'window_seconds' must be an integer >= 1.")

    if rule_type == "distinct_threshold":
        if not isinstance(distinct_field, str) or not distinct_field.strip():
            raise RuleValidationError(
                f"{source_file}: 'distinct_field' is required for distinct_threshold rules."
            )

    mitre = raw.get("mitre") or {}
    if not isinstance(mitre, dict):
        raise RuleValidationError(f"{source_file}: 'mitre' must be a mapping if provided.")

    return DetectionRule(
        id=rule_id,
        name=name,
        description=description,
        severity=severity,
        rule_type=rule_type,
        match=match,
        exclude=tuple(exclude_raw),
        entity_type=entity_type,
        entity_field=entity_field,
        enabled=bool(raw.get("enabled", True)),
        group_by=group_by.strip() if isinstance(group_by, str) else None,
        distinct_field=distinct_field.strip() if isinstance(distinct_field, str) else None,
        threshold=threshold,
        window_seconds=window_seconds,
        dedup_window_seconds=dedup_window_seconds,
        mitre_tactic=mitre.get("tactic"),
        mitre_technique=mitre.get("technique"),
        summary_template=raw.get("summary"),
        false_positives=_optional_str_tuple(raw, "false_positives", source_file),
        limitations=_optional_str_tuple(raw, "limitations", source_file),
        source_file=source_file,
    )


def load_detection_rules(rules_dir: Path | str, *, include_disabled: bool = False) -> list[DetectionRule]:
    """Load and validate all `*.yaml` / `*.yml` detection rules from `rules_dir`."""
    directory = Path(rules_dir)
    if not directory.exists():
        raise FileNotFoundError(f"Detection rules directory not found: {directory}")

    yaml_files = sorted(
        p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )
    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()

    for path in yaml_files:
        with path.open("r", encoding="utf-8") as handle:
            try:
                raw = yaml.safe_load(handle)
            except yaml.YAMLError as exc:
                raise RuleValidationError(f"{path}: invalid YAML syntax: {exc}") from exc

        rule = parse_detection_rule(raw, path)
        if rule.id in seen_ids:
            raise RuleValidationError(f"{path}: duplicate detection rule id {rule.id!r}.")
        seen_ids.add(rule.id)

        if include_disabled or rule.enabled:
            rules.append(rule)

    rules.sort(key=lambda r: r.id)
    return rules


@dataclass(frozen=True)
class CorrelationStep:
    """One ordered stage inside a multi-event CorrelationRule."""

    name: str
    match: dict[str, Any]
    exclude: tuple[dict[str, Any], ...] = ()
    min_count: int = 1
    join_field: str | None = None


@dataclass(frozen=True)
class CorrelationRule:
    """Validated multi-step sequence correlation rule from `rules/correlation/*.yaml`."""

    id: str
    name: str
    description: str
    severity: str
    join_field: str
    entity_type: str
    window_seconds: int
    steps: tuple[CorrelationStep, ...]
    enabled: bool = True
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    summary_template: str | None = None
    false_positives: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    source_file: Path | None = None


def parse_correlation_rule(raw: dict[str, Any], source_file: Path) -> CorrelationRule:
    """Validate and construct a CorrelationRule from a parsed YAML mapping."""
    if not isinstance(raw, dict):
        raise RuleValidationError(f"{source_file}: rule root must be a YAML mapping.")

    rule_id = _require_non_empty_str(raw, "id", source_file)
    name = _require_non_empty_str(raw, "name", source_file)
    description = str(raw.get("description") or "").strip()
    severity = _require_non_empty_str(raw, "severity", source_file).lower()
    if severity not in VALID_ALERT_SEVERITIES:
        raise RuleValidationError(
            f"{source_file}: invalid severity {severity!r}; expected one of {sorted(VALID_ALERT_SEVERITIES)}."
        )

    join_field = _require_non_empty_str(raw, "join_field", source_file)
    entity_type = _require_non_empty_str(raw, "entity_type", source_file).lower()
    if entity_type not in VALID_ENTITY_TYPES:
        raise RuleValidationError(
            f"{source_file}: invalid entity_type {entity_type!r}; expected one of {sorted(VALID_ENTITY_TYPES)}."
        )

    window_seconds = raw.get("window_seconds")
    if not isinstance(window_seconds, int) or window_seconds < 1:
        raise RuleValidationError(f"{source_file}: 'window_seconds' must be an integer >= 1.")

    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, list) or len(raw_steps) < 2:
        raise RuleValidationError(
            f"{source_file}: 'steps' must be a list with at least 2 ordered stages."
        )

    steps: list[CorrelationStep] = []
    for idx, step_raw in enumerate(raw_steps):
        if not isinstance(step_raw, dict):
            raise RuleValidationError(f"{source_file}: step #{idx + 1} must be a mapping.")
        step_name = str(step_raw.get("name") or f"step_{idx + 1}").strip()
        step_match = step_raw.get("match")
        if not isinstance(step_match, dict) or not step_match:
            raise RuleValidationError(
                f"{source_file}: step '{step_name}' requires a non-empty 'match' mapping."
            )
        step_exclude = step_raw.get("exclude") or []
        if not isinstance(step_exclude, list) or not all(isinstance(x, dict) for x in step_exclude):
            raise RuleValidationError(
                f"{source_file}: step '{step_name}' 'exclude' must be a list of mappings."
            )
        min_count = step_raw.get("min_count", 1)
        if not isinstance(min_count, int) or min_count < 1:
            raise RuleValidationError(
                f"{source_file}: step '{step_name}' 'min_count' must be an integer >= 1."
            )
        step_join = step_raw.get("join_field")
        if step_join is not None and (not isinstance(step_join, str) or not step_join.strip()):
            raise RuleValidationError(
                f"{source_file}: step '{step_name}' 'join_field' must be a non-empty string."
            )
        steps.append(
            CorrelationStep(
                name=step_name,
                match=step_match,
                exclude=tuple(step_exclude),
                min_count=min_count,
                join_field=step_join.strip() if isinstance(step_join, str) else None,
            )
        )

    mitre = raw.get("mitre") or {}
    if not isinstance(mitre, dict):
        raise RuleValidationError(f"{source_file}: 'mitre' must be a mapping if provided.")

    return CorrelationRule(
        id=rule_id,
        name=name,
        description=description,
        severity=severity,
        join_field=join_field,
        entity_type=entity_type,
        window_seconds=window_seconds,
        steps=tuple(steps),
        enabled=bool(raw.get("enabled", True)),
        mitre_tactic=mitre.get("tactic"),
        mitre_technique=mitre.get("technique"),
        summary_template=raw.get("summary"),
        false_positives=_optional_str_tuple(raw, "false_positives", source_file),
        limitations=_optional_str_tuple(raw, "limitations", source_file),
        source_file=source_file,
    )


def load_correlation_rules(
    rules_dir: Path | str, *, include_disabled: bool = False
) -> list[CorrelationRule]:
    """Load and validate all `*.yaml` / `*.yml` correlation rules from `rules_dir`."""
    directory = Path(rules_dir)
    if not directory.exists():
        raise FileNotFoundError(f"Correlation rules directory not found: {directory}")

    yaml_files = sorted(
        p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )
    rules: list[CorrelationRule] = []
    seen_ids: set[str] = set()

    for path in yaml_files:
        with path.open("r", encoding="utf-8") as handle:
            try:
                raw = yaml.safe_load(handle)
            except yaml.YAMLError as exc:
                raise RuleValidationError(f"{path}: invalid YAML syntax: {exc}") from exc

        rule = parse_correlation_rule(raw, path)
        if rule.id in seen_ids:
            raise RuleValidationError(f"{path}: duplicate correlation rule id {rule.id!r}.")
        seen_ids.add(rule.id)

        if include_disabled or rule.enabled:
            rules.append(rule)

    rules.sort(key=lambda r: r.id)
    return rules
