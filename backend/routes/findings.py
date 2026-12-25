"""Findings, resources, and risk acceptance endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dependencies import Actor, require_role
from core.config import get_settings
from database.database import get_db
from database.models import (
    AuditLog,
    FindingHistory,
    FindingRecord,
    Resource,
)

router = APIRouter(tags=["findings"])


class AcceptRiskRequest(BaseModel):
    reason: str
    expires_at: datetime | None = None


def serialize_finding_summary(f: FindingRecord) -> dict:
    return {
        "id": f.id,
        "fingerprint": f.fingerprint,
        "legacy_finding_id": f.legacy_finding_id,
        "project_id": f.project_id,
        "resource_name": f.resource_name,
        "check_id": f.check_id,
        "legacy_control_id": f.legacy_control_id,
        "control_id": f.control_id,
        "is_official_cis": f.is_official_cis,
        "category": f.category,
        "severity": f.severity,
        "risk_score": f.risk_score,
        "title": f.title,
        "status": f.status,
        "has_ai_analysis": bool(f.ai_analyses),
        "first_seen_at": f.first_seen_at.isoformat(),
        "last_seen_at": f.last_seen_at.isoformat(),
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
    }


@router.get("/findings")
def list_findings(
    project_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    control_id: str | None = None,
    search: str | None = None,
    min_risk: float = 0.0,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = project_id or get_settings().gcp_project_id
    stmt = select(FindingRecord).where(FindingRecord.project_id == pid, FindingRecord.risk_score >= min_risk)
    if severity:
        stmt = stmt.where(FindingRecord.severity == severity.upper())
    if status:
        stmt = stmt.where(FindingRecord.status == status.upper())
    if control_id:
        stmt = stmt.where(FindingRecord.control_id == control_id)

    rows = db.scalars(stmt.order_by(FindingRecord.risk_score.desc())).all()
    if search:
        q = search.lower()
        rows = [
            r
            for r in rows
            if q in r.title.lower()
            or q in r.resource_name.lower()
            or q in r.legacy_finding_id.lower()
            or q in r.control_id.lower()
        ]
    return {"findings": [serialize_finding_summary(r) for r in rows]}


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    f = db.get(FindingRecord, finding_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found.")

    res = db.get(Resource, f.resource_id)
    history = db.scalars(
        select(FindingHistory).where(FindingHistory.finding_id == f.id).order_by(FindingHistory.recorded_at.asc())
    ).all()

    return {
        **serialize_finding_summary(f),
        "description": f.description,
        "static_remediation": f.static_remediation,
        "evidence": f.evidence,
        "risk_breakdown": f.risk_breakdown,
        "risk_acceptance_reason": f.risk_acceptance_reason,
        "resource_url": res.console_url if res else "",
        "resource_labels": res.labels if res else {},
        "latest_ai_analysis": (
            {
                "id": f.ai_analyses[0].id,
                "provider": f.ai_analyses[0].provider,
                "model": f.ai_analyses[0].model,
                "prompt_version": f.ai_analyses[0].prompt_version,
                "validation_passed": f.ai_analyses[0].validation_passed,
                "validation_notes": f.ai_analyses[0].validation_notes,
                "latency_ms": f.ai_analyses[0].latency_ms,
                "created_at": f.ai_analyses[0].created_at.isoformat(),
                "analysis": f.ai_analyses[0].analysis_json,
            }
            if f.ai_analyses
            else None
        ),
        "remediations": [
            {
                "id": r.id,
                "source": r.source,
                "validation_passed": r.validation_passed,
                "validation_notes": r.validation_notes,
                "approval_status": r.approval_status,
                "approved_by": r.approved_by,
                "approval_note": r.approval_note,
                "approved_at": r.approved_at.isoformat() if r.approved_at else None,
                "created_at": r.created_at.isoformat(),
                "proposal": r.proposal_json,
            }
            for r in f.remediations
        ],
        "history": [
            {
                "scan_id": h.scan_id,
                "event_type": h.event_type,
                "previous_status": h.previous_status,
                "new_status": h.new_status,
                "risk_score_at_scan": h.risk_score_at_scan,
                "recorded_at": h.recorded_at.isoformat(),
            }
            for h in history
        ],
    }


@router.post("/findings/{finding_id}/accept-risk")
def accept_risk(
    finding_id: str,
    req: AcceptRiskRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ADMIN")),
):
    f = db.get(FindingRecord, finding_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    f.status = "ACCEPTED_RISK"
    f.risk_acceptance_reason = req.reason
    f.risk_acceptance_expires_at = req.expires_at or datetime.now(timezone.utc)
    db.add(
        AuditLog(
            actor=actor.subject,
            action="RISK_ACCEPTED",
            target_type="finding",
            target_id=f.id,
            metadata_json={"reason": req.reason},
        )
    )
    db.commit()
    return {"id": f.id, "status": f.status}


@router.get("/resources")
def list_resources(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = project_id or get_settings().gcp_project_id
    resources = db.scalars(select(Resource).where(Resource.project_id == pid).order_by(Resource.resource_name)).all()
    findings = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == pid, FindingRecord.status != "RESOLVED")
    ).all()

    output = []
    for r in resources:
        res_open = [f for f in findings if f.resource_id == r.resource_id]
        output.append(
            {
                "resource_id": r.resource_id,
                "resource_name": r.resource_name,
                "resource_type": r.resource_type,
                "console_url": r.console_url,
                "labels": r.labels,
                "open_findings_count": len(res_open),
                "max_severity": max((f.severity for f in res_open), key=lambda s: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(s, 0), default="CLEAN"),
                "failed_checks": [f.check_id for f in res_open],
                "last_seen_at": r.last_seen_at.isoformat(),
            }
        )
    return {"resources": output}
