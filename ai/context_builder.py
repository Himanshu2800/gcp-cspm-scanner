"""Builds bounded, redacted, injection-checked context payloads for AI calls."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ai.redactor import redact_value
from rag.retriever import detect_prompt_injection
from rag.vector_store import RetrievedChunk

MAX_FIELD_LEN = 2000


@dataclass
class SanitizedFindingContext:
    payload: dict[str, Any]
    serialized_json: str
    kb_text: str
    injection_flags: list[str]


def _truncate_strings(obj: Any) -> Any:
    if isinstance(obj, str):
        return obj[:MAX_FIELD_LEN]
    if isinstance(obj, dict):
        return {str(k)[:128]: _truncate_strings(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_truncate_strings(i) for i in obj[:50]]
    return obj


def _scan_for_injections(obj: Any, path: str = "root") -> list[str]:
    flags: list[str] = []
    if isinstance(obj, str):
        hit = detect_prompt_injection(obj)
        if hit:
            flags.append(f"{path}: {hit}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            flags.extend(_scan_for_injections(str(k), f"{path}.{k}[key]"))
            flags.extend(_scan_for_injections(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            flags.extend(_scan_for_injections(item, f"{path}[{idx}]"))
    return flags


def build_finding_context(finding: dict[str, Any], kb_chunks: list[RetrievedChunk]) -> SanitizedFindingContext:
    raw_bounded = _truncate_strings(finding)
    redacted = redact_value(raw_bounded)
    flags = _scan_for_injections(redacted)

    kb_text = "\n\n".join(
        f"[{c.control_id or c.source_id}] {c.title}\n{c.content[:1500]}" for c in kb_chunks
    ) or "No matching knowledge base documentation found."

    return SanitizedFindingContext(
        payload=redacted,
        serialized_json=json.dumps(redacted, indent=2, default=str),
        kb_text=kb_text,
        injection_flags=flags,
    )
