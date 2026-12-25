"""Dashboard, compliance matrix, report export, and audit log routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dependencies import Actor, require_role
from backend.services.report_service import build_compliance_matrix, build_dashboard_metrics, export_report
from core.config import get_settings
from database.database import get_db
from database.models import AuditLog

router = APIRouter(tags=["reporting"])


@router.get("/dashboard")
def dashboard(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = project_id or get_settings().gcp_project_id
    return build_dashboard_metrics(db, pid)


@router.get("/compliance")
def compliance(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = project_id or get_settings().gcp_project_id
    return {"controls": build_compliance_matrix(db, pid)}


@router.post("/reports/export")
def reports_export(
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    project_id: str | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ANALYST")),
):
    pid = project_id or get_settings().gcp_project_id
    return export_report(db, pid, fmt=format)


@router.get("/audit-logs")
def audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ADMIN")),
):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return {
        "logs": [
            {
                "id": r.id,
                "actor": r.actor,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "metadata": r.metadata_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }
