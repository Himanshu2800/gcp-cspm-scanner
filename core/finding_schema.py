"""Pydantic v2 contracts for v1 scanner reports, normalized v2 findings, and AI outputs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from core.severity import Severity

FindingStatus = Literal[
    "OPEN",
    "TRIAGED",
    "REMEDIATION_PROPOSED",
    "PENDING_APPROVAL",
    "VERIFICATION_PENDING",
    "RESOLVED",
    "REOPENED",
    "ACCEPTED_RISK",
]


class V1ScanMetadata(BaseModel):
    project_id: str
    scanner: str = "gcs-public-bucket-scanner v1.0"
    scanned_at: datetime
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    partial_errors: list[str] | None = None
    fixture_source: str | None = None
    buckets_scanned: list[str] | None = None


class V1Finding(BaseModel):
    finding_id: str
    bucket_name: str
    project_id: str
    severity: Severity
    cis_control: str
    title: str
    description: str
    remediation: str
    resource_url: str
    detected_at: datetime
    extra: dict[str, Any] = Field(default_factory=dict)


class V1ScanReport(BaseModel):
    scan_metadata: V1ScanMetadata
    findings: list[V1Finding] = Field(default_factory=list)


class RiskBreakdown(BaseModel):
    severity_score: float
    exposure_score: float
    asset_criticality_score: float
    data_sensitivity_score: float
    compliance_impact_score: float
    total_score: float
    criticality_is_unknown: bool = False
    data_sensitivity_is_unknown: bool = False
    formula: str = "0.30*S + 0.25*E + 0.20*A + 0.15*D + 0.10*C"


class NormalizedFindingV2(BaseModel):
    fingerprint: str
    legacy_finding_id: str
    project_id: str
    resource_id: str
    resource_type: str = "storage_bucket"
    resource_name: str
    resource_url: str
    check_id: str
    legacy_control_id: str
    control_id: str
    is_official_cis: bool
    category: str
    severity: Severity
    title: str
    description: str
    static_remediation: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    evidence_hash: str
    labels: dict[str, str] = Field(default_factory=dict)
    risk_score: float = 0.0
    risk_breakdown: RiskBreakdown | None = None
    detected_at: datetime
    status: FindingStatus = "OPEN"


class NormalizedScanV2(BaseModel):
    project_id: str
    scanner_name: str
    scanner_version: str
    started_at: datetime
    total_findings: int
    severity_counts: dict[str, int]
    status: Literal["COMPLETED", "PARTIAL_ERROR", "FAILED"]
    source_type: Literal["live_gcp", "imported_json", "seed_fixture"] = "imported_json"
    buckets_scanned: list[str] = Field(default_factory=list)
    partial_errors: list[str] = Field(default_factory=list)
    fixture_source: str | None = None
    findings: list[NormalizedFindingV2] = Field(default_factory=list)


class AICitation(BaseModel):
    source_type: Literal["finding_evidence", "cis_kb", "gcp_doc", "scan_history"]
    ref: str
    snippet: str | None = None


class AIFindingAnalysis(BaseModel):
    finding_fingerprint: str
    provider: str
    model: str
    prompt_version: str
    summary: str
    root_cause: str
    why_dangerous: str
    potential_attack_scenarios: list[str]
    known_facts: list[str]
    assumptions_and_unknowns: list[str]
    risk_score_explanation: str
    priority_recommendation: Literal["FIX_IMMEDIATELY", "FIX_THIS_SPRINT", "SCHEDULE_HARDENING", "MONITOR"]
    citations: list[AICitation] = Field(default_factory=list)
    prompt_injection_detected: bool = False


class RemediationCommand(BaseModel):
    purpose: str
    command: str
    is_destructive: bool = False
    operational_impact: str


class AIRemediationProposal(BaseModel):
    finding_fingerprint: str
    target_resource: str
    provider: str
    model: str
    prompt_version: str
    requires_human_approval: Literal[True] = True
    auto_execute_allowed: Literal[False] = False
    cli_commands: list[RemediationCommand]
    terraform_snippet: str
    rollback_note: str
    verification_steps: list[str]
