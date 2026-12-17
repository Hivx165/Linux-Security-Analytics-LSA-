"""Rule-based detection, correlation, and alert management engines."""

from lsa.engine.alert_manager import AlertManager, AnalysisResult, AnalysisService
from lsa.engine.correlation import CorrelationEngine
from lsa.engine.detection import DetectionEngine, DetectionFinding, compute_fingerprint
from lsa.engine.matcher import get_event_field, matches_condition, matches_rule_filter
from lsa.engine.rule_loader import (
    CorrelationRule,
    CorrelationStep,
    DetectionRule,
    RuleValidationError,
    load_correlation_rules,
    load_detection_rules,
    parse_correlation_rule,
    parse_detection_rule,
)

__all__ = [
    "AlertManager",
    "AnalysisResult",
    "AnalysisService",
    "CorrelationEngine",
    "CorrelationRule",
    "CorrelationStep",
    "DetectionEngine",
    "DetectionFinding",
    "DetectionRule",
    "RuleValidationError",
    "compute_fingerprint",
    "get_event_field",
    "load_correlation_rules",
    "load_detection_rules",
    "matches_condition",
    "matches_rule_filter",
    "parse_correlation_rule",
    "parse_detection_rule",
]
