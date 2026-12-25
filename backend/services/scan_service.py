"""Scan ingestion, normalization, persistence, and longitudinal diff service."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.finding_schema import NormalizedScanV2
from core.normalizer import normalize_v1_report
from core.scan_diff import compute_scan_diff
from database.models import (
    AuditLog,
    FindingHistory,
    FindingRecord,
    Project,
    Resource,
    Scan,
)
from rag.knowledge_ingestion import seed_compliance_controls
from scanners.gcp_storage_scanner import scan_project as run_live_storage_scan


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_project(db: Session, project_id: str) -> Project:
    proj = db.get(Project, project_id)
    if proj is None:
        proj = Project(project_id=project_id, display_name=project_id, environment="lab")
        db.add(proj)
        db.flush()
    return proj


def ingest_scan_report(
    db: Session,
    raw_report: dict[str, Any],
    actor: str = "system",
    source_type: str = "imported_json",
    allow_resolve: bool = False,
) -> Scan:
    """Validate, normalize, diff, and persist a v1 scan JSON report transactionally.

    Safety rule: Imported JSON reports NEVER auto-resolve existing open findings unless
    `allow_resolve=True` is explicitly passed by an ADMIN. Live GCP scans only resolve
    absent findings when `status == COMPLETED` and `buckets_scanned` is non-empty
    (preventing silent enumeration failures from wiping findings to 0).
    """
    seed_compliance_controls(db)
    norm: NormalizedScanV2 = normalize_v1_report(raw_report, source_type=source_type)
    ensure_project(db, norm.project_id)

    scan = Scan(
        scan_id=str(uuid.uuid4()),
        project_id=norm.project_id,
        scanner_name=norm.scanner_name,
        scanner_version=norm.scanner_version,
        status=norm.status,
        total_findings=norm.total_findings,
        severity_counts=norm.severity_counts,
        partial_errors=norm.partial_errors,
        fixture_source=norm.fixture_source or source_type,
        started_at=norm.started_at,
        completed_at=_utcnow(),
    )
    db.add(scan)
    db.flush()

    existing_records = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == norm.project_id)
    ).all()
    existing_by_fp = {rec.fingerprint: rec.status for rec in existing_records}
    record_by_fp = {rec.fingerprint: rec for rec in existing_records}
    current_by_fp = {f.fingerprint: f for f in norm.findings}

    # Upsert resources seen in current scan (deduplicated per bucket in batch)
    seen_resources: dict[str, Resource] = {}
    for f in norm.findings:
        res = seen_resources.get(f.resource_id) or db.get(Resource, f.resource_id)
        if res is None:
            res = Resource(
                resource_id=f.resource_id,
                project_id=f.project_id,
                resource_type=f.resource_type,
                resource_name=f.resource_name,
                console_url=f.resource_url,
                labels=f.labels,
                config_snapshot={f.check_id: f.evidence},
                last_seen_at=norm.started_at,
            )
            db.add(res)
            seen_resources[f.resource_id] = res
        else:
            res.labels = {**(res.labels or {}), **f.labels}
            snap = dict(res.config_snapshot or {})
            snap[f.check_id] = f.evidence
            res.config_snapshot = snap
            res.last_seen_at = norm.started_at
            seen_resources[f.resource_id] = res
    db.flush()

    has_open = any(st not in ("RESOLVED", "ACCEPTED_RISK") for st in existing_by_fp.values())
    live_coverage_ok = source_type != "live_gcp" or not has_open or len(norm.buckets_scanned) > 0
    can_resolve = allow_resolve and (norm.status == "COMPLETED") and live_coverage_ok

    transitions = compute_scan_diff(
        existing_by_fp=existing_by_fp,
        current_fps=current_by_fp.keys(),
        scan_completed_cleanly=can_resolve,
    )

    for diff in transitions:
        if diff.event_type == "RESOLVED":
            rec = record_by_fp[diff.fingerprint]
            rec.status = "RESOLVED"
            rec.resolved_at = norm.started_at
            db.add(
                FindingHistory(
                    scan_id=scan.scan_id,
                    finding_id=rec.id,
                    event_type="RESOLVED",
                    previous_status=diff.previous_status,
                    new_status="RESOLVED",
                    risk_score_at_scan=rec.risk_score,
                    recorded_at=norm.started_at,
                )
            )
            continue

        nf = current_by_fp[diff.fingerprint]
        rec = record_by_fp.get(diff.fingerprint)
        if rec is None:
            rec = FindingRecord(
                id=str(uuid.uuid4()),
                fingerprint=nf.fingerprint,
                legacy_finding_id=nf.legacy_finding_id,
                project_id=nf.project_id,
                resource_id=nf.resource_id,
                resource_name=nf.resource_name,
                check_id=nf.check_id,
                legacy_control_id=nf.legacy_control_id,
                control_id=nf.control_id,
                is_official_cis=nf.is_official_cis,
                category=nf.category,
                severity=nf.severity.value,
                risk_score=nf.risk_score,
                risk_breakdown=nf.risk_breakdown.model_dump() if nf.risk_breakdown else {},
                title=nf.title,
                description=nf.description,
                static_remediation=nf.static_remediation,
                evidence=nf.evidence,
                evidence_hash=nf.evidence_hash,
                status=diff.new_status,
                first_seen_at=nf.detected_at,
                last_seen_at=nf.detected_at,
            )
            db.add(rec)
            db.flush()
            record_by_fp[nf.fingerprint] = rec
        else:
            rec.severity = nf.severity.value
            rec.risk_score = nf.risk_score
            rec.risk_breakdown = nf.risk_breakdown.model_dump() if nf.risk_breakdown else {}
            rec.evidence = nf.evidence
            rec.evidence_hash = nf.evidence_hash
            rec.description = nf.description
            rec.static_remediation = nf.static_remediation
            rec.last_seen_at = nf.detected_at
            rec.status = diff.new_status
            if diff.event_type == "REOPENED":
                rec.resolved_at = None

        db.add(
            FindingHistory(
                scan_id=scan.scan_id,
                finding_id=rec.id,
                event_type=diff.event_type,
                previous_status=diff.previous_status,
                new_status=diff.new_status,
                risk_score_at_scan=rec.risk_score,
                recorded_at=norm.started_at,
            )
        )

    db.add(
        AuditLog(
            actor=actor,
            action="SCAN_IMPORT_FORCE_RESOLVE" if (source_type == "imported_json" and can_resolve) else "SCAN_INGESTED",
            target_type="scan",
            target_id=scan.scan_id,
            metadata_json={
                "project_id": scan.project_id,
                "total_findings": scan.total_findings,
                "status": scan.status,
                "source_type": source_type,
                "allow_resolve": can_resolve,
                "fixture_source": scan.fixture_source,
            },
        )
    )
    db.commit()
    db.refresh(scan)
    return scan


def trigger_live_scan(db: Session, project_id: str, actor: str, min_severity: str = "LOW") -> Scan:
    report = run_live_storage_scan(project_id, min_severity=min_severity)
    return ingest_scan_report(db, report, actor=actor, source_type="live_gcp", allow_resolve=True)


def diff_two_scans(db: Session, base_scan_id: str, target_scan_id: str) -> dict[str, Any]:
    base_events = db.scalars(
        select(FindingHistory).where(FindingHistory.scan_id == base_scan_id)
    ).all()
    target_events = db.scalars(
        select(FindingHistory).where(FindingHistory.scan_id == target_scan_id)
    ).all()

    base_open = {e.finding_id for e in base_events if e.new_status != "RESOLVED"}
    target_open = {e.finding_id for e in target_events if e.new_status != "RESOLVED"}

    new_ids = sorted(target_open - base_open)
    resolved_ids = sorted(base_open - target_open)
    persistent_ids = sorted(base_open & target_open)

    def _hydrate(ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        rows = db.scalars(select(FindingRecord).where(FindingRecord.id.in_(ids))).all()
        return [
            {
                "id": r.id,
                "legacy_finding_id": r.legacy_finding_id,
                "resource_name": r.resource_name,
                "severity": r.severity,
                "control_id": r.control_id,
                "risk_score": r.risk_score,
                "title": r.title,
            }
            for r in rows
        ]

    return {
        "base_scan_id": base_scan_id,
        "target_scan_id": target_scan_id,
        "counts": {
            "new": len(new_ids),
            "resolved": len(resolved_ids),
            "persistent": len(persistent_ids),
        },
        "new": _hydrate(new_ids),
        "resolved": _hydrate(resolved_ids),
        "persistent": _hydrate(persistent_ids),
    }
