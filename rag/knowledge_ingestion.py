"""Idempotent knowledge base & compliance crosswalk ingestion."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.normalizer import load_compliance_crosswalk
from database.models import ComplianceControl, KnowledgeChunk
from rag.document_processor import chunk_markdown_file
from rag.embeddings import embed_texts

SOURCES_DIR = Path(__file__).resolve().parent / "knowledge_sources"


def seed_compliance_controls(db: Session) -> int:
    cw = load_compliance_crosswalk()
    inserted = 0
    for control_id, meta in cw.get("controls", {}).items():
        existing = db.get(ComplianceControl, control_id)
        if existing is None:
            db.add(
                ComplianceControl(
                    control_id=control_id,
                    benchmark_name=meta["benchmark_name"],
                    benchmark_version=str(meta["benchmark_version"]),
                    title=meta["title"],
                    is_official_cis=bool(meta.get("is_official_cis", False)),
                    description=meta.get("description", ""),
                    crosswalk_refs=meta.get("crosswalk_refs", {}),
                )
            )
            inserted += 1
    db.commit()
    return inserted


def ingest_knowledge_base(db: Session, sources_dir: Path = SOURCES_DIR) -> tuple[int, str]:
    seed_compliance_controls(db)
    chunks = []
    for md_path in sorted(sources_dir.glob("*.md")):
        chunks.extend(chunk_markdown_file(md_path, service="storage"))

    existing_hashes = set(db.scalars(select(KnowledgeChunk.content_hash)).all())
    new_chunks = [c for c in chunks if c.content_hash not in existing_hashes]
    if not new_chunks:
        return 0, "skipped_already_indexed"

    vectors, provider = embed_texts([f"{c.title}\n{c.content}" for c in new_chunks])
    for chunk, vec in zip(new_chunks, vectors):
        db.add(
            KnowledgeChunk(
                source_id=chunk.source_id,
                control_id=chunk.control_id,
                service=chunk.service,
                title=chunk.title,
                content=chunk.content,
                content_hash=chunk.content_hash,
                embedding=vec,
            )
        )
    db.commit()
    return len(new_chunks), provider


if __name__ == "__main__":
    from database.database import SessionLocal, init_db

    init_db()
    with SessionLocal() as session:
        count, prov = ingest_knowledge_base(session)
        print(f"Ingested {count} knowledge chunks via {prov}")
