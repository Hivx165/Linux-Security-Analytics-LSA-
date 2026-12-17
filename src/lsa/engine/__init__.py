"""Rule-based detection, correlation, and alert management engines."""

from lsa.engine.detection import DetectionEngine, DetectionFinding, compute_fingerprint
from lsa.engine.matcher import get_event_field, matches_condition, matches_rule_filter
from lsa.engine.rule_loader import (
    DetectionRule,
    RuleValidationError,
    load_detection_rules,
    parse_detection_rule,
)

__all__ = [
    "DetectionEngine",
    "DetectionFinding",
    "DetectionRule",
    "RuleValidationError",
    "compute_fingerprint",
    "get_event_field",
    "load_detection_rules",
    "matches_condition",
    "matches_rule_filter",
    "parse_detection_rule",
]
