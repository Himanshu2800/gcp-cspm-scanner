"""AI service orchestrating caching, RAG retrieval, validation, and immutable audit logs."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ai.chat_assistant import answer_question
from ai.finding_analyzer import analyze_finding
from ai.prompt_templates import PROMPT_VERSION
from ai.remediation_generator import generate_remediation
from database.models import (
    AIAnalysisRecord,
    AuditLog,
    ChatMessage,
    ChatSession,
    FindingRecord,
    RemediationRecord,
)
from rag.embeddings import embed_query
from rag.retriever import retrieve_context
from rag.vector_store import search_knowledge_chunks


def _finding_to_dict(rec: FindingRecord) -> dict[str, Any]:
    return {
        "id": rec.id,
        "fingerprint": rec.fingerprint,
        "legacy_finding_id": rec.legacy_finding_id,
        "project_id": rec.project_id,
        "resource_name": rec.resource_name,
        "check_id": rec.check_id,
        "control_id": rec.control_id,
        "is_official_cis": rec.is_official_cis,
        "category": rec.category,
        "severity": rec.severity,
        "risk_score": rec.risk_score,
        "risk_breakdown": rec.risk_breakdown,
        "title": rec.title,
        "description": rec.description,
        "static_remediation": rec.static_remediation,
        "evidence": rec.evidence,
    }


def analyze_finding_with_cache(
    db: Session,
    finding: FindingRecord,
    actor: str,
    force_refresh: bool = False,
) -> tuple[AIAnalysisRecord, bool]:
    if not force_refresh:
        cached = db.scalars(
            select(AIAnalysisRecord)
            .where(
                AIAnalysisRecord.finding_id == finding.id,
                AIAnalysisRecord.evidence_hash == finding.evidence_hash,
                AIAnalysisRecord.prompt_version == PROMPT_VERSION,
            )
            .order_by(AIAnalysisRecord.created_at.desc())
        ).first()
        if cached is not None:
            return cached, True

    vec, _ = embed_query(f"{finding.control_id} {finding.title}")
    kb_chunks = search_knowledge_chunks(db, vec, top_k=2, control_id=finding.control_id)
    if not kb_chunks:
        kb_chunks = search_knowledge_chunks(db, vec, top_k=2)

    analysis, validation, latency_ms = analyze_finding(_finding_to_dict(finding), kb_chunks)
    record = AIAnalysisRecord(
        id=str(uuid.uuid4()),
        finding_id=finding.id,
        evidence_hash=finding.evidence_hash,
        provider=analysis.provider,
        model=analysis.model,
        prompt_version=analysis.prompt_version,
        analysis_json=analysis.model_dump(),
        validation_passed=validation.passed,
        validation_notes=validation.notes,
        latency_ms=latency_ms,
    )
    db.add(record)
    if finding.status == "OPEN":
        finding.status = "TRIAGED"
    db.add(
        AuditLog(
            actor=actor,
            action="AI_ANALYSIS_GENERATED",
            target_type="finding",
            target_id=finding.id,
            metadata_json={
                "provider": analysis.provider,
                "model": analysis.model,
                "validation_passed": validation.passed,
                "prompt_injection_detected": analysis.prompt_injection_detected,
                "latency_ms": latency_ms,
            },
        )
    )
    db.commit()
    db.refresh(record)
    return record, False


def draft_remediation(db: Session, finding: FindingRecord, actor: str) -> RemediationRecord:
    vec, _ = embed_query(f"remediate {finding.control_id} {finding.check_id}")
    kb_chunks = search_knowledge_chunks(db, vec, top_k=2, control_id=finding.control_id)
    proposal, validation = generate_remediation(_finding_to_dict(finding), kb_chunks)

    rec = RemediationRecord(
        id=str(uuid.uuid4()),
        finding_id=finding.id,
        source=f"ai_{proposal.provider}",
        proposal_json=proposal.model_dump(),
        validation_passed=validation.passed,
        validation_notes=validation.notes,
        approval_status="PENDING_REVIEW" if validation.passed else "VALIDATION_FAILED",
    )
    db.add(rec)
    if finding.status in ("OPEN", "TRIAGED"):
        finding.status = "REMEDIATION_PROPOSED" if validation.passed else finding.status
    db.add(
        AuditLog(
            actor=actor,
            action="AI_REMEDIATION_DRAFTED",
            target_type="remediation",
            target_id=rec.id,
            metadata_json={
                "finding_id": finding.id,
                "validation_passed": validation.passed,
                "validation_notes": validation.notes,
            },
        )
    )
    db.commit()
    db.refresh(rec)
    return rec


def approve_remediation(
    db: Session,
    remediation: RemediationRecord,
    actor: str,
    decision: str,
    note: str = "",
) -> RemediationRecord:
    remediation.approval_status = "APPROVED_MANUAL_APPLY" if decision == "approve" else "REJECTED"
    remediation.approved_by = actor
    remediation.approval_note = note
    remediation.approved_at = datetime.now(timezone.utc)

    finding = db.get(FindingRecord, remediation.finding_id)
    if finding is not None and decision == "approve" and finding.status != "RESOLVED":
        finding.status = "VERIFICATION_PENDING"

    db.add(
        AuditLog(
            actor=actor,
            action=f"REMEDIATION_{decision.upper()}",
            target_type="remediation",
            target_id=remediation.id,
            metadata_json={"finding_id": remediation.finding_id, "note": note},
        )
    )
    db.commit()
    db.refresh(remediation)
    return remediation


def handle_chat_turn(
    db: Session,
    project_id: str,
    question: str,
    actor: str,
    session_id: str | None = None,
) -> dict[str, Any]:
    session = db.get(ChatSession, session_id) if session_id else None
    if session is None:
        session = ChatSession(session_id=str(uuid.uuid4()), project_id=project_id, actor=actor)
        db.add(session)
        db.flush()

    db.add(ChatMessage(session_id=session.session_id, role="user", content=question))
    bundle = retrieve_context(db, project_id, question)
    reply = answer_question(question, bundle)

    msg = ChatMessage(
        session_id=session.session_id,
        role="assistant",
        content=reply.answer,
        route_taken=reply.route_taken,
        citations=reply.citations,
    )
    db.add(msg)
    db.add(
        AuditLog(
            actor=actor,
            action="CHAT_QUERY_BLOCKED" if reply.route_taken == "BLOCKED" else "CHAT_QUERY_ANSWERED",
            target_type="chat_session",
            target_id=session.session_id,
            metadata_json={"route_taken": reply.route_taken, "provider": reply.provider},
        )
    )
    db.commit()
    db.refresh(msg)
    return {
        "session_id": session.session_id,
        "message_id": msg.id,
        "answer": reply.answer,
        "route_taken": reply.route_taken,
        "provider": reply.provider,
        "model": reply.model,
        "citations": reply.citations,
        "created_at": msg.created_at.isoformat(),
    }
