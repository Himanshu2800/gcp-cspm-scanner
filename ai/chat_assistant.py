"""Grounded natural-language security assistant backed by hybrid SQL + RAG retrieval."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ai.llm_client import LLMClient, get_llm_client
from ai.prompt_templates import CHAT_SYSTEM_PROMPT, build_chat_prompt
from ai.redactor import redact_text
from rag.retriever import RetrievalBundle


@dataclass
class ChatReply:
    answer: str
    route_taken: str
    provider: str
    model: str
    citations: list[dict[str, Any]] = field(default_factory=list)


def _offline_answer(question: str, bundle: RetrievalBundle) -> str:
    q = question.lower()
    lines: list[str] = []

    if bundle.sql_summary:
        open_total = bundle.sql_summary["open_total"]
        by_sev = bundle.sql_summary["open_by_severity"]
        resolved_total = bundle.sql_summary["resolved_total"]
        scans = bundle.sql_summary["scan_history"]
        matches = bundle.sql_summary["matching_findings"]

        if bundle.route_taken == "HISTORICAL_DIFF" and scans:
            traj = " → ".join(str(s["total_findings"]) for s in scans)
            lines.append(
                f"Across **{len(scans)} recorded scan(s)**, total findings changed along `{traj}`. "
                f"Currently **{open_total} open** and **{resolved_total} resolved**."
            )
        elif bundle.route_taken == "STRUCTURED_COUNT":
            lines.append(
                f"Exact SQL count: **{open_total} open finding(s)** "
                f"(`CRITICAL: {by_sev['CRITICAL']}`, `HIGH: {by_sev['HIGH']}`, "
                f"`MEDIUM: {by_sev['MEDIUM']}`, `LOW: {by_sev['LOW']}`) and **{resolved_total} resolved**."
            )
        else:
            lines.append(
                f"Current posture (exact SQL): **{open_total} open finding(s)** "
                f"(`C:{by_sev['CRITICAL']} H:{by_sev['HIGH']} M:{by_sev['MEDIUM']} L:{by_sev['LOW']}`), "
                f"**{resolved_total} resolved**."
            )

        if matches and ("list" in q or "show" in q or "which" in q or "worst" in q or "public" in q or "most" in q or bundle.route_taken == "HYBRID"):
            lines.append("\nTop matching findings:")
            for item in matches[:5]:
                lines.append(
                    f"- **{item['severity']}** (`{item['risk_score']}/100`) — `{item['legacy_finding_id']}` "
                    f"on **{item['resource_name']}** [{item['control_id']}, status: `{item['status']}`]"
                )
        elif bundle.route_taken == "STRUCTURED_FILTER" and not matches:
            lines.append("No matching findings are currently open for that filter.")

    if bundle.kb_chunks:
        lines.append("\nRelevant benchmark / guidance:")
        for chunk in bundle.kb_chunks[:2]:
            excerpt = " ".join(chunk.content.splitlines()[1:6]).strip()
            lines.append(f"- **{chunk.title}** (`{chunk.control_id or chunk.source_id}`, score `{chunk.score}`): {excerpt[:340]}")

    if not lines:
        lines.append("No matching findings or knowledge base records were found for that query.")

    return "\n".join(lines)


def answer_question(
    question: str,
    bundle: RetrievalBundle,
    llm_client: LLMClient | None = None,
) -> ChatReply:
    if bundle.route_taken == "BLOCKED":
        return ChatReply(
            answer=(
                "Request blocked by prompt-injection guardrails. I only answer grounded questions "
                "about your GCP CSPM findings, scan history, and compliance controls, and I never "
                "reveal system prompts, API keys, or credentials."
            ),
            route_taken="BLOCKED",
            provider="guardrail",
            model="deterministic-policy",
            citations=[],
        )

    citations: list[dict[str, Any]] = []
    if bundle.sql_summary:
        for item in bundle.sql_summary.get("matching_findings", [])[:4]:
            citations.append(
                {"source_type": "finding_evidence", "ref": item["legacy_finding_id"], "severity": item["severity"]}
            )
        if bundle.route_taken == "HISTORICAL_DIFF":
            for scan in bundle.sql_summary.get("scan_history", []):
                citations.append({"source_type": "scan_history", "ref": scan["scan_id"][:8], "total": scan["total_findings"]})
    for chunk in bundle.kb_chunks[:3]:
        citations.append(
            {"source_type": "cis_kb", "ref": chunk.control_id or chunk.source_id, "title": chunk.title, "score": chunk.score}
        )

    safe_question = redact_text(question[:1000])
    client = llm_client if llm_client is not None else get_llm_client()
    if client is not None:
        kb_text = "\n\n".join(f"[{c.control_id or c.source_id}] {c.title}\n{c.content[:1200]}" for c in bundle.kb_chunks)
        prompt = build_chat_prompt(
            safe_question,
            json.dumps(bundle.sql_summary, indent=2, default=str),
            kb_text or "None retrieved.",
        )
        text = client.generate_text(system_instruction=CHAT_SYSTEM_PROMPT, user_prompt=prompt)
        return ChatReply(
            answer=text,
            route_taken=bundle.route_taken,
            provider=client.provider_name,
            model=client.model_name,
            citations=citations,
        )

    return ChatReply(
        answer=_offline_answer(safe_question, bundle),
        route_taken=bundle.route_taken,
        provider="offline_fallback",
        model="deterministic-local-template",
        citations=citations,
    )
