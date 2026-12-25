"""Deterministic composite risk scoring engine (0–100 scale).

NOTE: This formula is a custom prioritisation model — not an official CIS calculation.
"""

from __future__ import annotations

from core.finding_schema import NormalizedFindingV2, RiskBreakdown
from core.severity import SEVERITY_SCORES

CRITICALITY_MAP = {
    "prod": 100.0,
    "production": 100.0,
    "critical": 100.0,
    "high": 85.0,
    "staging": 60.0,
    "stage": 60.0,
    "dev": 30.0,
    "development": 30.0,
    "lab": 30.0,
    "test": 25.0,
}

SENSITIVITY_MAP = {
    "restricted": 100.0,
    "pii": 100.0,
    "financial": 100.0,
    "secret": 100.0,
    "confidential": 75.0,
    "internal": 45.0,
    "public": 10.0,
}


def compute_exposure_score(finding: NormalizedFindingV2) -> float:
    if finding.check_id in ("PUBLIC_IAM_ALL_USERS", "LEGACY_ACL_PUBLIC"):
        return 100.0
    if finding.check_id == "PUBLIC_IAM_ALL_AUTH_USERS":
        return 80.0
    if finding.check_id == "PAP_NOT_ENFORCED":
        return 45.0
    if finding.check_id == "UBLA_DISABLED":
        return 40.0
    return 15.0


def compute_asset_criticality(labels: dict[str, str]) -> tuple[float, bool]:
    for key in ("criticality", "environment", "env"):
        val = (labels.get(key) or "").strip().lower()
        if val in CRITICALITY_MAP:
            return CRITICALITY_MAP[val], False
    return 50.0, True


def compute_data_sensitivity(labels: dict[str, str]) -> tuple[float, bool]:
    for key in ("data-classification", "data_classification", "sensitivity"):
        val = (labels.get(key) or "").strip().lower()
        if val in SENSITIVITY_MAP:
            return SENSITIVITY_MAP[val], False
    return 50.0, True


def compute_compliance_impact(finding: NormalizedFindingV2) -> float:
    return 90.0 if finding.is_official_cis else 40.0


def score_finding(finding: NormalizedFindingV2) -> RiskBreakdown:
    """Calculate Risk = 0.30*S + 0.25*E + 0.20*A + 0.15*D + 0.10*C."""
    s = float(SEVERITY_SCORES[finding.severity])
    e = compute_exposure_score(finding)
    a, crit_unknown = compute_asset_criticality(finding.labels)
    d, sens_unknown = compute_data_sensitivity(finding.labels)
    c = compute_compliance_impact(finding)

    total = round(0.30 * s + 0.25 * e + 0.20 * a + 0.15 * d + 0.10 * c, 1)
    return RiskBreakdown(
        severity_score=s,
        exposure_score=e,
        asset_criticality_score=a,
        data_sensitivity_score=d,
        compliance_impact_score=c,
        total_score=total,
        criticality_is_unknown=crit_unknown,
        data_sensitivity_is_unknown=sens_unknown,
    )
