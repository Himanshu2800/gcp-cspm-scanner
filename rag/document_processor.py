"""Section-aware document chunker with SHA-256 content hashing for idempotent RAG ingestion."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

CONTROL_RE = re.compile(r"Control ID:\s*([A-Z0-9._-]+)")


@dataclass(frozen=True)
class ProcessedChunk:
    source_id: str
    control_id: str | None
    service: str
    title: str
    content: str
    content_hash: str


def chunk_markdown_file(path: Path, service: str = "storage") -> list[ProcessedChunk]:
    raw = path.read_text(encoding="utf-8")
    sections = re.split(r"\n---\n", raw)
    chunks: list[ProcessedChunk] = []

    for section in sections:
        text = section.strip()
        if not text:
            continue
        first_line = text.splitlines()[0].lstrip("#").strip()
        match = CONTROL_RE.search(text)
        control_id = match.group(1) if match else None
        content_hash = hashlib.sha256(f"{path.name}|{text}".encode("utf-8")).hexdigest()
        chunks.append(
            ProcessedChunk(
                source_id=path.name,
                control_id=control_id,
                service=service,
                title=first_line[:250],
                content=text,
                content_hash=content_hash,
            )
        )
    return chunks
