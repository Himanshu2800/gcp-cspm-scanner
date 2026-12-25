"""Deterministic validator for AI-generated analyses and remediation commands."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from core.finding_schema import AIFindingAnalysis, AIRemediationProposal

SAFE_CHARS_RE = re.compile(r"[A-Za-z0-9 ._:/=-]+")
ALLOWED_FLAGS = {
    "describe": {"--project"},
    "update": {
        "--project",
        "--uniform-bucket-level-access",
        "--public-access-prevention",
        "--versioning",
        "--log-bucket",
    },
    "remove-iam-policy-binding": {"--project", "--member", "--role"},
}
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
    expected_project_id: str | None = None,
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
        problem = _check_command(cmd, expected_uri, expected_project_id)
        if problem:
            notes.append(f"Command[{idx}] {problem}")

    return ValidationResult(passed=len(notes) == 0, notes=notes)


def _check_command(cmd: str, uri: str, project_id: str | None) -> str | None:
    """Allow only known command shapes; anything else is rejected."""
    if not SAFE_CHARS_RE.fullmatch(cmd):
        return "contains characters that are not allowed."
    parts = shlex.split(cmd)
    if len(parts) < 5 or parts[:3] != ["gcloud", "storage", "buckets"]:
        return "is not a 'gcloud storage buckets' command."
    verb, target, flags = parts[3], parts[4], parts[5:]
    if verb not in ALLOWED_FLAGS:
        return f"uses a blocked subcommand: {verb}"
    if target != uri:
        return f"does not target exactly {uri}."
    for flag in flags:
        name, _, value = flag.partition("=")
        if name not in ALLOWED_FLAGS[verb]:
            return f"uses a blocked flag: {name}"
        if name == "--member" and value not in ("allUsers", "allAuthenticatedUsers"):
            return "may only remove public members."
        if project_id and name == "--project" and value != project_id:
            return "targets a different project."
        if project_id and name == "--log-bucket" and value != f"gs://{project_id}-cspm-access-logs":
            return "sends logs to an unexpected bucket."
    return None
