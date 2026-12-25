"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.config import get_settings
from database.database import get_db, is_postgres
from database.models import KnowledgeChunk, Scan

router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    settings = get_settings()
    scans_count = db.scalar(select(func.count(Scan.scan_id))) or 0
    kb_count = db.scalar(select(func.count(KnowledgeChunk.id))) or 0
    return {
        "status": "ok",
        "project_id": settings.gcp_project_id,
        "database_backend": "postgresql+pgvector" if is_postgres() else "sqlite_local",
        "ai_provider": settings.effective_ai_provider,
        "ai_model": settings.gemini_model if settings.effective_ai_provider == "gemini" else "deterministic-local-template",
        "embedding_model": settings.gemini_embedding_model if settings.effective_ai_provider == "gemini" else "offline_hash_projection",
        "auth_mode": settings.auth_mode,
        "scans_count": int(scans_count),
        "knowledge_chunks": int(kb_count),
    }
