"""Tests for v1->v2 normalization, CIS crosswalk reconciliation, dedup, and risk scoring."""

import json
from pathlib import Path

from core.normalizer import normalize_v1_report

FIXTURES = Path(__file__).parent / "fixtures"


def test_normalize_7_findings_crosswalk_and_risk_scores():
    raw = json.loads((FIXTURES / "scan_before_7_findings.json").read_text(encoding="utf-8"))
    norm = normalize_v1_report(raw)

    assert norm.project_id == "gcp-cspm-scanner-508611"
    assert norm.total_findings == 7
    assert norm.status == "COMPLETED"
    assert norm.severity_counts == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 2, "LOW": 4}

    by_check = {f.check_id: f for f in norm.findings}
    # Official CIS controls vs extended best practices reconciled accurately
    assert by_check["PUBLIC_IAM_ALL_USERS"].control_id == "CIS-GCP-5.1"
    assert by_check["PUBLIC_IAM_ALL_USERS"].is_official_cis is True
    assert by_check["PAP_NOT_ENFORCED"].control_id == "GCP-GCS-BP-PAP"
    assert by_check["PAP_NOT_ENFORCED"].is_official_cis is False
    assert by_check["VERSIONING_DISABLED"].control_id == "GCP-GCS-BP-VERSIONING"
    assert by_check["LOGGING_DISABLED"].control_id == "GCP-GCS-BP-LOGGING"

    # Risk = 0.30*100 + 0.25*100 + 0.20*30 + 0.15*50 + 0.10*90 = 77.5
    pub = by_check["PUBLIC_IAM_ALL_USERS"]
    assert pub.risk_score == 77.5
    assert pub.risk_breakdown is not None
    assert pub.risk_breakdown.data_sensitivity_is_unknown is True


def test_deduplication_prevents_duplicate_fingerprints():
    raw = json.loads((FIXTURES / "scan_after_3_logging.json").read_text(encoding="utf-8"))
    raw["findings"].append(raw["findings"][0])
    norm = normalize_v1_report(raw)
    assert norm.total_findings == 3
