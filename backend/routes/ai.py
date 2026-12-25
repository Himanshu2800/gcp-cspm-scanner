"""AI analysis, remediation draft/approval, and hybrid RAG chat routes."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dependencies import Actor, enforce_ai_rate_limit, require_role
from backend.services.ai_service import (
    analyze_finding_with_cache,
    approve_remediation,
    draft_remediation,
    handle_chat_turn,
)
from core.config import get_settings
from database.database import get_db
from database.models import FindingRecord, RemediationRecord

router = APIRouter(tags=["ai"])


class BatchAnalyzeRequest(BaseModel):
    finding_ids: list[str] = Field(min_length=1, max_length=10)
    force_refresh: bool = False


class RemediationDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = ""


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    project_id: str | None = None
    session_id: str | None = None


@router.post("/ai/analyze/{finding_id}")
def analyze_single(
    finding_id: str,
    force_refresh: bool = False,
    db: Session = Depends(get_db),
    actor: Actor = Depends(enforce_ai_rate_limit),
):
    finding = db.get(FindingRecord, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    record, cached = analyze_finding_with_cache(db, finding, actor=actor.subject, force_refresh=force_refresh)
    return {
        "cached": cached,
        "id": record.id,
        "provider": record.provider,
        "model": record.model,
        "validation_passed": record.validation_passed,
        "validation_notes": record.validation_notes,
        "latency_ms": record.latency_ms,
        "analysis": record.analysis_json,
    }


@router.post("/ai/analyze-batch")
def analyze_batch(
    req: BatchAnalyzeRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(enforce_ai_rate_limit),
):
    cap = get_settings().ai_max_batch_size
    if len(req.finding_ids) > cap:
        raise HTTPException(status_code=400, detail=f"Batch size exceeds limit of {cap}.")
    results = []
    for fid in req.finding_ids:
        f = db.get(FindingRecord, fid)
        if f is None:
            continue
        rec, cached = analyze_finding_with_cache(db, f, actor=actor.subject, force_refresh=req.force_refresh)
        results.append({"finding_id": fid, "cached": cached, "validation_passed": rec.validation_passed})
    return {"processed": len(results), "results": results}


@router.post("/ai/remediation/{finding_id}")
def create_remediation(
    finding_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(enforce_ai_rate_limit),
):
    finding = db.get(FindingRecord, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    rec = draft_remediation(db, finding, actor=actor.subject)
    return {
        "id": rec.id,
        "source": rec.source,
        "validation_passed": rec.validation_passed,
        "validation_notes": rec.validation_notes,
        "approval_status": rec.approval_status,
        "proposal": rec.proposal_json,
    }


@router.get("/remediations")
def list_remediations(
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    rows = db.scalars(select(RemediationRecord).order_by(RemediationRecord.created_at.desc())).all()
    return {
        "remediations": [
            {
                "id": r.id,
                "finding_id": r.finding_id,
                "legacy_finding_id": r.finding.legacy_finding_id if r.finding else "",
                "resource_name": r.finding.resource_name if r.finding else "",
                "severity": r.finding.severity if r.finding else "",
                "finding_status": r.finding.status if r.finding else "",
                "source": r.source,
                "validation_passed": r.validation_passed,
                "validation_notes": r.validation_notes,
                "approval_status": r.approval_status,
                "approved_by": r.approved_by,
                "approval_note": r.approval_note,
                "proposal": r.proposal_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/remediations/{remediation_id}/approve")
def decide_remediation(
    remediation_id: str,
    req: RemediationDecisionRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("ADMIN")),
):
    rec = db.get(RemediationRecord, remediation_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Remediation not found.")
    if req.decision == "approve" and not rec.validation_passed:
        raise HTTPException(status_code=400, detail="Cannot approve a remediation that failed validation.")
    updated = approve_remediation(db, rec, actor=actor.subject, decision=req.decision, note=req.note)
    return {
        "id": updated.id,
        "approval_status": updated.approval_status,
        "approved_by": updated.approved_by,
        "note": "Manual apply required — the platform never auto-executes commands on GCP.",
    }


@router.post("/ai/chat")
def chat(
    req: ChatRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_role("VIEWER")),
):
    pid = req.project_id or get_settings().gcp_project_id
    return handle_chat_turn(db, pid, req.question, actor=actor.subject, session_id=req.session_id)
