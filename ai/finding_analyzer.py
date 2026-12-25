"""Contextual finding explanation & risk narrative analyzer."""

from __future__ import annotations

import time
from typing import Any

from ai.context_builder import build_finding_context
from ai.llm_client import LLMClient, get_llm_client
from ai.prompt_templates import FINDING_ANALYSIS_SYSTEM_PROMPT, PROMPT_VERSION, build_finding_prompt
from ai.response_validator import ValidationResult, validate_finding_analysis
from core.finding_schema import AICitation, AIFindingAnalysis
from rag.vector_store import RetrievedChunk

IMPACT_BY_CHECK = {
    "PUBLIC_IAM_ALL_USERS": (
        "Anonymous users anywhere on the internet can enumerate or read/modify objects depending on the granted role.",
        [
            "Automated cloud bucket scanners discover the public bucket and list object keys.",
            "Bulk object download exposes stored artifacts and can cause unexpected egress billing charges.",
        ],
        "FIX_IMMEDIATELY",
    ),
    "PUBLIC_IAM_ALL_AUTH_USERS": (
        "Any holder of a Google account worldwide can access this bucket, effectively exposing it beyond your organization.",
        [
            "An external actor uses a free personal Google account to access internal resources.",
        ],
        "FIX_IMMEDIATELY",
    ),
    "LEGACY_ACL_PUBLIC": (
        "Legacy per-object ACL grants bypass centralized IAM reviews while Uniform Bucket-Level Access is off.",
        [
            "Security reviews inspecting only bucket IAM miss public per-object ACL exposure.",
        ],
        "FIX_IMMEDIATELY",
    ),
    "UBLA_DISABLED": (
        "Mixed IAM + legacy ACL permissions create authorization blind spots and increase risk of accidental exposure.",
        [
            "An outdated ACL entry remains publicly readable even after tightening bucket IAM policy.",
        ],
        "FIX_THIS_SPRINT",
    ),
    "PAP_NOT_ENFORCED": (
        "Public Access Prevention is only inherited rather than explicitly enforced on the bucket itself.",
        [
            "If an organization policy changes or is exempted, nothing at the bucket level blocks accidental allUsers bindings.",
        ],
        "FIX_THIS_SPRINT",
    ),
    "VERSIONING_DISABLED": (
        "Deleted or overwritten objects cannot be recovered from prior generations inside Cloud Storage.",
        [
            "Accidental deletion or ransomware-style overwrite permanently destroys bucket data.",
        ],
        "SCHEDULE_HARDENING",
    ),
    "LOGGING_DISABLED": (
        "Access/usage logs are not routed to a dedicated logging bucket, limiting detection and post-incident forensics.",
        [
            "Unauthorized object access or exfiltration occurs without bucket-level usage log evidence.",
        ],
        "SCHEDULE_HARDENING",
    ),
}


def _offline_analysis(
    finding: dict[str, Any],
    kb_chunks: list[RetrievedChunk],
    injection_flags: list[str],
) -> AIFindingAnalysis:
    check_id = finding["check_id"]
    bucket = finding["resource_name"]
    risk_breakdown = finding.get("risk_breakdown") or {}
    sens_unknown = bool(risk_breakdown.get("data_sensitivity_is_unknown", True))
    crit_unknown = bool(risk_breakdown.get("criticality_is_unknown", True))

    why_dangerous, scenarios, priority = IMPACT_BY_CHECK.get(
        check_id,
        (
            "This configuration deviates from the hardened Cloud Storage baseline.",
            ["Misconfigured controls weaken defense-in-depth posture."],
            "SCHEDULE_HARDENING",
        ),
    )

    known_facts = [
        f"Deterministic check '{check_id}' triggered on bucket '{bucket}' with severity {finding['severity']}.",
        f"Mapped control: {finding['control_id']} ({'official CIS' if finding.get('is_official_cis') else 'extended GCP best practice'}).",
        f"Scanner description: {finding['description']}",
    ]

    unknowns: list[str] = []
    if sens_unknown:
        unknowns.append(
            "Actual object contents and data sensitivity are unknown; the scanner inspects policy metadata only (default sensitivity score 50 used)."
        )
    if crit_unknown:
        unknowns.append("Asset criticality label is missing; defaulted to 50.")
    if injection_flags:
        unknowns.append(
            f"Potential indirect prompt injection text detected in untrusted metadata and neutralized ({len(injection_flags)} signal(s))."
        )
    if not unknowns:
        unknowns.append("Object-level contents are not inspected by this metadata-only CSPM scanner.")

    citations = [AICitation(source_type="finding_evidence", ref=finding["legacy_finding_id"])]
    if kb_chunks:
        top = kb_chunks[0]
        citations.append(AICitation(source_type="cis_kb", ref=top.control_id or top.source_id, snippet=top.title))

    score = finding.get("risk_score", 0.0)
    return AIFindingAnalysis(
        finding_fingerprint=finding["fingerprint"],
        provider="offline_fallback",
        model="deterministic-local-template",
        prompt_version=PROMPT_VERSION,
        summary=f"[{finding['severity']}] {finding['title']} on bucket '{bucket}' (Risk Score {score}/100).",
        root_cause=finding["description"],
        why_dangerous=why_dangerous,
        potential_attack_scenarios=scenarios,
        known_facts=known_facts,
        assumptions_and_unknowns=unknowns,
        risk_score_explanation=(
            f"Composite score {score}/100 = 0.30*S({risk_breakdown.get('severity_score', 0)}) "
            f"+ 0.25*E({risk_breakdown.get('exposure_score', 0)}) "
            f"+ 0.20*A({risk_breakdown.get('asset_criticality_score', 0)}) "
            f"+ 0.15*D({risk_breakdown.get('data_sensitivity_score', 0)}) "
            f"+ 0.10*C({risk_breakdown.get('compliance_impact_score', 0)})."
        ),
        priority_recommendation=priority,  # type: ignore[arg-type]
        citations=citations,
        prompt_injection_detected=bool(injection_flags),
    )


def analyze_finding(
    finding: dict[str, Any],
    kb_chunks: list[RetrievedChunk],
    llm_client: LLMClient | None = None,
) -> tuple[AIFindingAnalysis, ValidationResult, int]:
    start = time.perf_counter()
    ctx = build_finding_context(finding, kb_chunks)
    client = llm_client if llm_client is not None else get_llm_client()
    risk_breakdown = finding.get("risk_breakdown") or {}
    sens_unknown = bool(risk_breakdown.get("data_sensitivity_is_unknown", True))

    if client is not None:
        prompt = build_finding_prompt(ctx.serialized_json, ctx.kb_text)
        analysis = client.generate_structured(
            system_instruction=FINDING_ANALYSIS_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=AIFindingAnalysis,
        )
        analysis.provider = client.provider_name
        analysis.model = client.model_name
        analysis.prompt_version = PROMPT_VERSION
        if ctx.injection_flags:
            analysis.prompt_injection_detected = True
    else:
        analysis = _offline_analysis(ctx.payload, kb_chunks, ctx.injection_flags)

    validation = validate_finding_analysis(
        analysis,
        expected_fingerprint=finding["fingerprint"],
        data_sensitivity_is_unknown=sens_unknown,
    )
    latency_ms = int((time.perf_counter() - start) * 1000)
    return analysis, validation, latency_ms
