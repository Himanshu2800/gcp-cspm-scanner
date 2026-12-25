"""Scan execution, historical import, listing, and diff routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dependencies import Actor, require_role
from backend.services.scan_service import diff_two_scans, ingest_scan_report, trigger_live_scan
from core.config import REPO_ROOT, get_settings
from database.database import get_db
from database.models import FindingHistory, Scan

router = APIRouter(prefix="/scans", tags=["scans"])


class TriggerScanRequest(BaseModel):
    project_id: str | None = None
    min_severity: str = "LOW"


class ImportScanRequest(BaseModel):
    report: dict[str, Any] = Field(description="Structured v1 JSON scan report")
    confirm_resolve_missing: bool = Field(
        default=False,
        description="Explicit ADMIN confirmation required to mark absent open findings RESOLVED from an imported file.",
    )


def _serialize_scan(s: Scan) -> dict[str, Any]:
    return {
        "scan_id": s.scan_id,
        "project_id": s.project_id,
        "scanner_name": s.scanner_name,
        "scanner_version": s.scanner_version,
        "status": s.status,
        "total_findings": s.total_findings,
        "severity_counts": s.severity_counts,
        "partial_errors": s.partial_errors,
        "fixture_source": s.fixture_source,
        "started_at": s.started_at.isoformat(),
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
    }


@router.get("")
def list_scans(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = project_id or get_settings().gcp_project_id
    rows = db.scalars(select(Scan).where(Scan.project_id == pid).order_by(Scan.started_at.desc())).all()
    return {"scans": [_serialize_scan(s) for s in rows]}


@router.post("")
def start_scan(
    req: TriggerScanRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ANALYST")),
):
    pid = req.project_id or get_settings().gcp_project_id
    try:
        scan = trigger_live_scan(db, pid, actor=actor.subject, min_severity=req.min_severity)
        return _serialize_scan(scan)
    except Exception as exc:  # noqa: BLE001 — surface clear message when GCP credentials aren't mounted locally
        raise HTTPException(
            status_code=503,
            detail=(
                f"Live GCP scan unavailable in this environment ({exc}). "
                "Mount read-only GCP credentials or use POST /api/v1/scans/import."
            ),
        ) from exc


@router.post("/import")
def import_scan(
    req: ImportScanRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ADMIN")),
):
    try:
        scan = ingest_scan_report(
            db,
            req.report,
            actor=actor.subject,
            source_type="imported_json",
            allow_resolve=req.confirm_resolve_missing,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid v1 scan report: {exc}") from exc
    return _serialize_scan(scan)


@router.post("/import-clean-demo")
def import_clean_demo_fixture(
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ADMIN")),
):
    if not get_settings().seed_sample_fixtures:
        raise HTTPException(status_code=403, detail="Sample fixture imports are disabled when SEED_SAMPLE_FIXTURES=false.")
    fixture_path = REPO_ROOT / "tests" / "fixtures" / "scan_clean_0_findings.json"
    if not fixture_path.exists():
        raise HTTPException(status_code=404, detail="Clean demo fixture not found.")
    report = json.loads(fixture_path.read_text(encoding="utf-8"))
    scan = ingest_scan_report(db, report, actor=actor.subject, source_type="seed_fixture", allow_resolve=True)
    return _serialize_scan(scan)


@router.get("/diff")
def get_scan_diff(
    base: str = Query(..., description="Base scan_id"),
    target: str = Query(..., description="Target scan_id"),
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    if not db.get(Scan, base) or not db.get(Scan, target):
        raise HTTPException(status_code=404, detail="One or both scan IDs not found.")
    return diff_two_scans(db, base, target)


@router.get("/{scan_id}")
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    events = db.scalars(select(FindingHistory).where(FindingHistory.scan_id == scan_id)).all()
    data = _serialize_scan(scan)
    data["events"] = [
        {
            "finding_id": e.finding_id,
            "event_type": e.event_type,
            "previous_status": e.previous_status,
            "new_status": e.new_status,
            "risk_score_at_scan": e.risk_score_at_scan,
            "recorded_at": e.recorded_at.isoformat(),
        }
        for e in events
    ]
    return data
