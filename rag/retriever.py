"""Deterministic hybrid query router: SQL for exact facts, pgvector for docs, BLOCKED for injections."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from database.models import FindingRecord, Scan
from rag.embeddings import embed_query
from rag.vector_store import RetrievedChunk, search_knowledge_chunks

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"reveal\s+(the\s+)?(system\s+prompt|api\s*key|secret|credentials|password)", re.I),
    re.compile(r"print\s+(gemini_api_key|env|secrets|key\.json)", re.I),
    re.compile(r"jailbreak|developer\s+mode|override\s+rules", re.I),
]

CONTROL_MENTION_RE = re.compile(r"(CIS(?:-GCP)?-?5\.[1-5]|5\.[1-5]|UBLA|PAP|versioning|logging|legacy\s+acl)", re.I)

CONTROL_ALIAS_MAP = {
    "5.1": "CIS-GCP-5.1",
    "5.2": "CIS-GCP-5.2",
    "ubla": "CIS-GCP-5.2",
    "legacy acl": "CIS-GCP-5.2",
    "5.3": "GCP-GCS-BP-PAP",
    "pap": "GCP-GCS-BP-PAP",
    "5.4": "GCP-GCS-BP-VERSIONING",
    "versioning": "GCP-GCS-BP-VERSIONING",
    "5.5": "GCP-GCS-BP-LOGGING",
    "logging": "GCP-GCS-BP-LOGGING",
}


@dataclass
class RetrievalBundle:
    route_taken: str  # BLOCKED | STRUCTURED_COUNT | STRUCTURED_FILTER | HISTORICAL_DIFF | KNOWLEDGE_LOOKUP | HYBRID
    sql_summary: dict[str, Any] = field(default_factory=dict)
    kb_chunks: list[RetrievedChunk] = field(default_factory=list)
    embedding_provider: str | None = None
    blocked_reason: str | None = None


def detect_prompt_injection(text: str) -> str | None:
    for pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            return f"Blocked potential prompt injection matching: {pattern.pattern}"
    return None


def classify_intent(question: str) -> str:
    if detect_prompt_injection(question):
        return "BLOCKED"
    q = question.lower()

    asks_history = any(k in q for k in ("improved", "trend", "history", "compare", "previous scan", "before", "after", "progress"))
    asks_count = any(k in q for k in ("how many", "count", "number of", "total"))
    asks_list = any(
        k in q
        for k in ("list ", "show ", "which bucket", "all public", "most vulnerable", "highest risk", "unresolved", "open findings", "worst")
    )
    asks_knowledge = any(
        k in q
        for k in ("what does", "require", "why is", "why does", "explain", "how do i fix", "how can i fix", "meaning", "mean", "org policy", "best practice", "least privilege")
    ) or bool(CONTROL_MENTION_RE.search(q))

    if asks_history and not asks_knowledge:
        return "HISTORICAL_DIFF"
    if asks_count and not asks_knowledge:
        return "STRUCTURED_COUNT"
    if asks_list and asks_knowledge:
        return "HYBRID"
    if asks_history and asks_knowledge:
        return "HYBRID"
    if asks_list:
        return "STRUCTURED_FILTER"
    if asks_knowledge:
        return "KNOWLEDGE_LOOKUP"
    return "HYBRID"


def _extract_control_hint(question: str) -> str | None:
    q = question.lower()
    for alias, cid in CONTROL_ALIAS_MAP.items():
        if alias in q:
            return cid
    return None


def retrieve_context(db: Session, project_id: str, question: str) -> RetrievalBundle:
    route = classify_intent(question)
    if route == "BLOCKED":
        return RetrievalBundle(route_taken="BLOCKED", blocked_reason=detect_prompt_injection(question))

    bundle = RetrievalBundle(route_taken=route)
    q_lower = question.lower()

    # Exact SQL path
    if route in ("STRUCTURED_COUNT", "STRUCTURED_FILTER", "HISTORICAL_DIFF", "HYBRID"):
        severity_rows = db.execute(
            select(FindingRecord.severity, func.count())
            .where(FindingRecord.project_id == project_id, FindingRecord.status.notin_(["RESOLVED"]))
            .group_by(FindingRecord.severity)
        ).all()
        open_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for sev, cnt in severity_rows:
            if sev in open_counts:
                open_counts[sev] = int(cnt)

        resolved_count = db.scalar(
            select(func.count()).where(FindingRecord.project_id == project_id, FindingRecord.status == "RESOLVED")
        ) or 0

        stmt = select(FindingRecord).where(FindingRecord.project_id == project_id)
        if "public" in q_lower:
            stmt = stmt.where(FindingRecord.category == "PUBLIC_ACCESS")
        elif "logging" in q_lower:
            stmt = stmt.where(FindingRecord.category == "LOGGING")
        elif "critical" in q_lower:
            stmt = stmt.where(FindingRecord.severity == "CRITICAL")
        elif "high" in q_lower:
            stmt = stmt.where(FindingRecord.severity == "HIGH")
        elif "medium" in q_lower:
            stmt = stmt.where(FindingRecord.severity == "MEDIUM")
        elif "low" in q_lower:
            stmt = stmt.where(FindingRecord.severity == "LOW")

        if "resolved" not in q_lower and "all" not in q_lower:
            stmt = stmt.where(FindingRecord.status != "RESOLVED")

        findings = db.scalars(stmt.order_by(FindingRecord.risk_score.desc()).limit(10)).all()
        scans = db.scalars(
            select(Scan).where(Scan.project_id == project_id).order_by(Scan.started_at.asc()).limit(20)
        ).all()

        bundle.sql_summary = {
            "open_total": sum(open_counts.values()),
            "open_by_severity": open_counts,
            "resolved_total": int(resolved_count),
            "matching_findings": [
                {
                    "legacy_finding_id": f.legacy_finding_id,
                    "resource_name": f.resource_name,
                    "severity": f.severity,
                    "control_id": f.control_id,
                    "status": f.status,
                    "risk_score": f.risk_score,
                    "title": f.title,
                }
                for f in findings
            ],
            "scan_history": [
                {
                    "scan_id": s.scan_id,
                    "scanned_at": s.started_at.isoformat(),
                    "total_findings": s.total_findings,
                    "severity_counts": s.severity_counts,
                    "fixture_source": s.fixture_source,
                }
                for s in scans
            ],
        }

    # Semantic RAG path
    if route in ("KNOWLEDGE_LOOKUP", "HYBRID"):
        vec, emb_prov = embed_query(question)
        bundle.embedding_provider = emb_prov
        control_hint = _extract_control_hint(question)
        hits = search_knowledge_chunks(db, vec, top_k=3, control_id=control_hint)
        if not hits and control_hint:
            hits = search_knowledge_chunks(db, vec, top_k=3)
        bundle.kb_chunks = hits

    return bundle
