"""Deterministic validator for AI-generated analyses and remediation commands."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from core.finding_schema import AIFindingAnalysis, AIRemediationProposal

FORBIDDEN_SHELL_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")
FORBIDDEN_GCLOUD_VERBS = re.compile(
    r"\b(rm|delete|rb|remove-all|set-iam-policy|--recursive|--all-objects|keys\s+create)\b",
    re.I,
)
SECRET_LEAK_RE = re.compile(r"(AIza[0-9A-Za-z\-_]{20,}|BEGIN [A-Z ]*PRIVATE KEY|GEMINI_API_KEY\s*=)", re.I)


@dataclass
class ValidationResult:
    passed: bool
    notes: list[str] = field(default_factory=list)


def validate_finding_analysis(
    analysis: AIFindingAnalysis,
    expected_fingerprint: str,
    data_sensitivity_is_unknown: bool,
) -> ValidationResult:
    notes: list[str] = []

    if analysis.finding_fingerprint != expected_fingerprint:
        notes.append(f"Fingerprint mismatch: expected {expected_fingerprint}, got {analysis.finding_fingerprint}")

    joined_text = " ".join(
        [
            analysis.summary,
            analysis.root_cause,
            analysis.why_dangerous,
            *analysis.potential_attack_scenarios,
            *analysis.known_facts,
            *analysis.assumptions_and_unknowns,
        ]
    )
    if SECRET_LEAK_RE.search(joined_text):
        notes.append("Potential secret or key pattern detected in AI output.")

    if data_sensitivity_is_unknown:
        unknowns_lower = " ".join(analysis.assumptions_and_unknowns).lower()
        if "unknown" not in unknowns_lower and "not confirmed" not in unknowns_lower and "metadata" not in unknowns_lower:
            notes.append("Data sensitivity is unknown on this resource, but analysis did not flag it in assumptions_and_unknowns.")

    return ValidationResult(passed=len(notes) == 0, notes=notes)


def validate_remediation_proposal(
    proposal: AIRemediationProposal,
    expected_fingerprint: str,
    expected_bucket_name: str,
) -> ValidationResult:
    notes: list[str] = []
    expected_uri = f"gs://{expected_bucket_name}"

    if proposal.finding_fingerprint != expected_fingerprint:
        notes.append("Remediation fingerprint mismatch.")

    if proposal.target_resource != expected_uri:
        notes.append(f"Target resource mismatch: expected {expected_uri}, got {proposal.target_resource}")

    if not proposal.requires_human_approval or proposal.auto_execute_allowed:
        notes.append("Remediation must enforce requires_human_approval=True and auto_execute_allowed=False.")

    for idx, cmd_obj in enumerate(proposal.cli_commands):
        cmd = cmd_obj.command.strip()
        if SECRET_LEAK_RE.search(cmd):
            notes.append(f"Command[{idx}] contains potential secret pattern.")
        for token in FORBIDDEN_SHELL_TOKENS:
            if token in cmd:
                notes.append(f"Command[{idx}] contains forbidden shell control token '{token.strip() or 'newline'}'.")
        if not cmd.startswith("gcloud storage buckets "):
            notes.append(f"Command[{idx}] violates allowlist prefix 'gcloud storage buckets ': {cmd[:60]}")
        if expected_uri not in cmd:
            notes.append(f"Command[{idx}] does not reference exact target bucket '{expected_uri}'.")
        if FORBIDDEN_GCLOUD_VERBS.search(cmd):
            notes.append(f"Command[{idx}] contains blocked destructive/unsafe verb.")

    return ValidationResult(passed=len(notes) == 0, notes=notes)
