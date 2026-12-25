"""Vector search abstraction: native pgvector on PostgreSQL, pure-Python cosine on SQLite."""

from __future__ import annotations

import math
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.database import is_postgres
from database.models import KnowledgeChunk


@dataclass(frozen=True)
class RetrievedChunk:
    id: str
    source_id: str
    control_id: str | None
    title: str
    content: str
    score: float


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def search_knowledge_chunks(
    db: Session,
    query_vector: list[float],
    top_k: int = 3,
    control_id: str | None = None,
    service: str | None = None,
) -> list[RetrievedChunk]:
    if is_postgres():
        distance = KnowledgeChunk.embedding.cosine_distance(query_vector)
        stmt = select(KnowledgeChunk, (1.0 - distance).label("score"))
        if control_id:
            stmt = stmt.where(KnowledgeChunk.control_id == control_id)
        if service:
            stmt = stmt.where(KnowledgeChunk.service == service)
        stmt = stmt.order_by(distance).limit(top_k)
        rows = db.execute(stmt).all()
        return [
            RetrievedChunk(
                id=chunk.id,
                source_id=chunk.source_id,
                control_id=chunk.control_id,
                title=chunk.title,
                content=chunk.content,
                score=round(float(score or 0.0), 4),
            )
            for chunk, score in rows
        ]

    # SQLite fallback: pure Python cosine similarity
    stmt = select(KnowledgeChunk)
    if control_id:
        stmt = stmt.where(KnowledgeChunk.control_id == control_id)
    if service:
        stmt = stmt.where(KnowledgeChunk.service == service)
    chunks = db.scalars(stmt).all()

    scored = [
        RetrievedChunk(
            id=c.id,
            source_id=c.source_id,
            control_id=c.control_id,
            title=c.title,
            content=c.content,
            score=round(_cosine(query_vector, list(c.embedding or [])), 4),
        )
        for c in chunks
    ]
    scored.sort(key=lambda item: item.score, reverse=True)
    return scored[:top_k]
