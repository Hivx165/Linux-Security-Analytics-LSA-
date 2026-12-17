"""Alert deduplication, evidence linking, and end-to-end analysis orchestration."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import time

from lsa.config import AppConfig
from lsa.engine.correlation import CorrelationEngine
from lsa.engine.detection import DetectionEngine, DetectionFinding
from lsa.engine.rule_loader import load_correlation_rules, load_detection_rules
from lsa.models import Alert
from lsa.storage import AlertRepository, Database, EventRepository


@dataclass
class AnalysisResult:
    """Outcome and timing metrics for a single Detection + Correlation run."""

    events_scanned: int = 0
    detection_rules_loaded: int = 0
    correlation_rules_loaded: int = 0
    detection_findings: int = 0
    correlation_findings: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    alerts_unchanged: int = 0
    elapsed_ms: float = 0.0
    alerts: list[Alert] = field(default_factory=list)


class AlertManager:
    """Persist findings into SQLite with fingerprint-based deduplication."""

    def __init__(self, alert_repo: AlertRepository) -> None:
        self.alert_repo = alert_repo

    def process_findings(
        self, findings: Sequence[DetectionFinding]
    ) -> tuple[int, int, int, list[Alert]]:
        """Persist or deduplicate findings.

        Returns:
            (created_count, updated_count, unchanged_count, affected_alerts)
        """
        created = 0
        updated = 0
        unchanged = 0
        affected: list[Alert] = []

        for finding in findings:
            existing = self.alert_repo.find_open_by_fingerprint(finding.fingerprint)
            if existing is None:
                alert = Alert(
                    rule_id=finding.rule_id,
                    rule_name=finding.rule_name,
                    engine_type=finding.engine_type,
                    severity=finding.severity,
                    entity_type=finding.entity_type,
                    entity_value=finding.entity_value,
                    mitre_tactic=finding.mitre_tactic,
                    mitre_technique=finding.mitre_technique,
                    summary=finding.summary,
                    details=finding.details,
                    fingerprint=finding.fingerprint,
                    first_seen=finding.first_seen,
                    last_seen=finding.last_seen,
                    event_count=max(1, len(finding.event_ids) or len(finding.events)),
                )
                alert_id = self.alert_repo.create(alert, event_ids=finding.event_ids)
                persisted = self.alert_repo.get_by_id(alert_id)
                if persisted is not None:
                    affected.append(persisted)
                created += 1
                continue

            assert existing.id is not None
            existing_evidence = {
                ev.id
                for ev in self.alert_repo.get_evidence_events(existing.id)
                if ev.id is not None
            }
            new_ids = [eid for eid in finding.event_ids if eid not in existing_evidence]
            has_newer_ts = finding.last_seen > existing.last_seen

            if not new_ids and not has_newer_ts:
                unchanged += 1
                continue

            self.alert_repo.update_occurrence(
                existing.id,
                last_seen=finding.last_seen,
                event_ids=finding.event_ids,
                summary=finding.summary,
                details=finding.details,
            )
            refreshed = self.alert_repo.get_by_id(existing.id)
            if refreshed is not None:
                affected.append(refreshed)
            updated += 1

        return created, updated, unchanged, affected


class AnalysisService:
    """Coordinate loading rules, querying events, running engines, and saving alerts."""

    def __init__(self, config: AppConfig, db: Database) -> None:
        self.config = config
        self.db = db
        self.event_repo = EventRepository(db)
        self.alert_repo = AlertRepository(db)
        self.alert_manager = AlertManager(self.alert_repo)

    def analyze(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 50000,
    ) -> AnalysisResult:
        """Run Detection + Correlation engines over stored events and persist alerts."""
        t0 = time.perf_counter()

        det_rules = load_detection_rules(self.config.rules.detection_dir)
        cor_rules = load_correlation_rules(self.config.rules.correlation_dir)

        events = self.event_repo.query(
            since=since,
            until=until,
            limit=limit,
            ascending=True,
        )

        det_findings = DetectionEngine(det_rules).evaluate(events)
        cor_findings = CorrelationEngine(cor_rules).evaluate(events)
        all_findings = [*det_findings, *cor_findings]

        created, updated, unchanged, alerts = self.alert_manager.process_findings(all_findings)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AnalysisResult(
            events_scanned=len(events),
            detection_rules_loaded=len(det_rules),
            correlation_rules_loaded=len(cor_rules),
            detection_findings=len(det_findings),
            correlation_findings=len(cor_findings),
            alerts_created=created,
            alerts_updated=updated,
            alerts_unchanged=unchanged,
            elapsed_ms=elapsed_ms,
            alerts=alerts,
        )
