"""Human-reviewed remediation draft generator (builds commands strictly from templates)."""

from __future__ import annotations

from typing import Any

from ai.context_builder import build_finding_context
from ai.llm_client import LLMClient, get_llm_client
from ai.prompt_templates import PROMPT_VERSION, REMEDIATION_SYSTEM_PROMPT, build_finding_prompt
from ai.response_validator import ValidationResult, validate_remediation_proposal
from core.finding_schema import AIRemediationProposal, RemediationCommand
from core.remediation_templates import build_canonical_remediation
from rag.vector_store import RetrievedChunk

TERRAFORM_HINTS = {
    "PUBLIC_IAM_ALL_USERS": "Remove the google_storage_bucket_iam_member resource granting allUsers and run `terraform plan`.",
    "PUBLIC_IAM_ALL_AUTH_USERS": "Replace allAuthenticatedUsers with a specific group or service account in Terraform.",
    "LEGACY_ACL_PUBLIC": "Enable `uniform_bucket_level_access = true` on the google_storage_bucket resource.",
    "UBLA_DISABLED": "Set `uniform_bucket_level_access = true` inside the google_storage_bucket block.",
    "PAP_NOT_ENFORCED": 'Set `public_access_prevention = "enforced"` inside the google_storage_bucket block.',
    "VERSIONING_DISABLED": "Add `versioning { enabled = true }` inside the google_storage_bucket block.",
    "LOGGING_DISABLED": "Apply `lab/logging_bucket.tf` and add `logging { log_bucket = google_storage_bucket.cspm_logs.name }`.",
}

IMPACT_NOTES = {
    "PUBLIC_IAM_ALL_USERS": "Immediately blocks anonymous downloads; verify no static public website relies on this bucket.",
    "PUBLIC_IAM_ALL_AUTH_USERS": "Blocks access from arbitrary external Google accounts; grant explicit group IAM if needed.",
    "PAP_NOT_ENFORCED": "Blocks future public IAM grants; safe on private buckets.",
    "VERSIONING_DISABLED": "Retains noncurrent object versions which can modestly increase storage costs; pair with lifecycle rules.",
    "LOGGING_DISABLED": "Routes usage logs into the dedicated log bucket; confirm log delivery IAM exists first.",
}


def _template_command(finding: dict[str, Any]) -> RemediationCommand:
    bucket = finding["resource_name"]
    project_id = finding["project_id"]
    check_id = finding["check_id"]
    evidence = finding.get("evidence") or {}
    cmd = build_canonical_remediation(
        check_id=check_id,
        bucket_name=bucket,
        project_id=project_id,
        evidence=evidence,
    )
    return RemediationCommand(
        purpose=f"Remediate {check_id} on {bucket}",
        command=cmd,
        is_destructive=False,
        operational_impact=IMPACT_NOTES.get(check_id, "Review operational dependencies before applying."),
    )


def _offline_remediation(finding: dict[str, Any]) -> AIRemediationProposal:
    bucket = finding["resource_name"]
    project_id = finding["project_id"]
    check_id = finding["check_id"]
    target_uri = f"gs://{bucket}"

    return AIRemediationProposal(
        finding_fingerprint=finding["fingerprint"],
        target_resource=target_uri,
        provider="offline_fallback",
        model="deterministic-local-template",
        prompt_version=PROMPT_VERSION,
        requires_human_approval=True,
        auto_execute_allowed=False,
        cli_commands=[_template_command(finding)],
        terraform_snippet=TERRAFORM_HINTS.get(check_id, "Reconcile bucket configuration in Terraform and verify with `terraform plan`."),
        rollback_note="Capture current IAM/bucket metadata JSON before applying changes so state can be restored if workloads break.",
        verification_steps=[
            f"gcloud storage buckets describe {target_uri} --project={project_id}",
            f"python scanners/gcp_storage_scanner.py --project {project_id}",
            "Confirm the finding transitions to RESOLVED in the next clean scan.",
        ],
    )


def generate_remediation(
    finding: dict[str, Any],
    kb_chunks: list[RetrievedChunk],
    llm_client: LLMClient | None = None,
) -> tuple[AIRemediationProposal, ValidationResult]:
    ctx = build_finding_context(finding, kb_chunks)
    client = llm_client if llm_client is not None else get_llm_client()
    canonical_cmd = _template_command(finding)

    if client is not None:
        prompt = build_finding_prompt(ctx.serialized_json, ctx.kb_text)
        proposal = client.generate_structured(
            system_instruction=REMEDIATION_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=AIRemediationProposal,
        )
        # Validate LLM output strictly before replacing commands with canonical templates.
        llm_check = validate_remediation_proposal(
            proposal,
            expected_fingerprint=finding["fingerprint"],
            expected_bucket_name=finding["resource_name"],
            expected_project_id=finding["project_id"],
            allowed_check_id=finding["check_id"],
        )
        proposal.provider = client.provider_name
        proposal.model = client.model_name
        proposal.prompt_version = PROMPT_VERSION
        proposal.target_resource = f"gs://{finding['resource_name']}"
        proposal.requires_human_approval = True
        proposal.auto_execute_allowed = False
        # Always build final surfaced CLI commands from trusted deterministic templates.
        proposal.cli_commands = [canonical_cmd]
        if not llm_check.passed:
            return proposal, llm_check
    else:
        proposal = _offline_remediation(ctx.payload)

    validation = validate_remediation_proposal(
        proposal,
        expected_fingerprint=finding["fingerprint"],
        expected_bucket_name=finding["resource_name"],
        expected_project_id=finding["project_id"],
        allowed_check_id=finding["check_id"],
    )
    return proposal, validation
