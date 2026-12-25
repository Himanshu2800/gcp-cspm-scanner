"""FastAPI entrypoint for the AI-Integrated GCP-CSPM Platform."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select

from backend.routes import ai, auth, findings, health, reporting, scans
from backend.services.scan_service import ingest_scan_report
from core.config import REPO_ROOT, get_settings
from database import database as db_mod
from database.models import Scan
from rag.knowledge_ingestion import ingest_knowledge_base


def bootstrap_data() -> None:
    """Idempotently initialize DB schema, KB chunks, and optional 7->3 demo baseline scans."""
    db_mod.init_db()
    settings = get_settings()
    with db_mod.SessionLocal() as db:
        ingest_knowledge_base(db)
        if settings.seed_sample_fixtures:
            count = db.scalar(select(func.count(Scan.scan_id))) or 0
            if count == 0:
                fixtures_dir = REPO_ROOT / "tests" / "fixtures"
                for filename in ("scan_before_7_findings.json", "scan_after_3_logging.json"):
                    path = fixtures_dir / filename
                    if path.exists():
                        payload = json.loads(path.read_text(encoding="utf-8"))
                        ingest_scan_report(
                            db,
                            payload,
                            actor="seed-bootstrap",
                            source_type="seed_fixture",
                            allow_resolve=True,
                        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    bootstrap_data()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AI-Integrated GCP-CSPM Platform API",
        version="2.0.0",
        description=(
            "Deterministic Python Cloud Storage CSPM scanner wrapped with "
            "normalization, risk prioritisation, guardrailed Gemini AI reasoning, "
            "and hybrid SQL + pgvector RAG."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    prefix = "/api/v1"
    app.include_router(health.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(scans.router, prefix=prefix)
    app.include_router(findings.router, prefix=prefix)
    app.include_router(ai.router, prefix=prefix)
    app.include_router(reporting.router, prefix=prefix)
    return app


app = create_app()
