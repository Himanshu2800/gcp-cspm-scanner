"""Normalize v1 scanner JSON reports into canonical NormalizedFindingV2 records."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from core.config import REPO_ROOT
from core.finding_schema import NormalizedFindingV2, NormalizedScanV2, V1Finding, V1ScanReport
from core.remediation_templates import build_canonical_remediation, is_valid_bucket_name
from core.risk_engine import score_finding
from core.severity import empty_severity_counts

CROSSWALK_PATH = REPO_ROOT / "rules" / "compliance_crosswalk.yaml"
ALLOWED_CONSOLE_PREFIX = "https://console.cloud.google.com/"


@lru_cache(maxsize=1)
def load_compliance_crosswalk(path: Path = CROSSWALK_PATH) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _canonical_hash(payload: Any) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _parse_scanner_name_version(raw: str) -> tuple[str, str]:
    parts = raw.strip().rsplit(" ", 1)
    if len(parts) == 2 and parts[1].startswith("v"):
        return parts[0], parts[1]
    return raw.strip(), "v1.0"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_labels(extra: dict[str, Any]) -> dict[str, str]:
    raw = extra.get("labels")
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def _build_fingerprint(finding: V1Finding, check_id: str) -> str:
    role = str(finding.extra.get("role", ""))
    principal = str(finding.extra.get("principal", finding.extra.get("entity", "")))
    key = f"{finding.project_id}|storage_bucket|{finding.bucket_name}|{check_id}|{role}|{principal}"
    return "sha256:" + hashlib.sha256(key.encode("utf-8")).hexdigest()


def normalize_v1_finding(item: V1Finding, crosswalk: dict[str, Any] | None = None) -> NormalizedFindingV2:
    cw = crosswalk or load_compliance_crosswalk()
    controls = cw.get("controls", {})
    legacy_map = cw.get("legacy_to_accurate_control", {})
    categories = cw.get("check_categories", {})

    check_id = item.finding_id.split("::", 1)[0] if "::" in item.finding_id else item.finding_id
    control_id = legacy_map.get(check_id, item.cis_control)
    is_official = bool(controls.get(control_id, {}).get("is_official_cis", False))
    category = categories.get(check_id, "CONFIGURATION")

    safe_bucket = item.bucket_name if is_valid_bucket_name(item.bucket_name) else ""
    safe_url = (
        item.resource_url
        if item.resource_url.startswith(ALLOWED_CONSOLE_PREFIX) and safe_bucket
        else (f"https://console.cloud.google.com/storage/browser/{safe_bucket}" if safe_bucket else "")
    )

    # Always generate remediation from trusted canonical templates — never echo untrusted JSON text!
    try:
        canonical_remediation = build_canonical_remediation(
            check_id=check_id,
            bucket_name=item.bucket_name,
            project_id=item.project_id,
            evidence=item.extra,
        )
    except ValueError:
        canonical_remediation = (
            "Untrusted or invalid resource identifier; inspect manually in Google Cloud Console."
        )

    labels = _extract_labels(item.extra)
    evidence_hash = _canonical_hash(
        {
            "check_id": check_id,
            "description": item.description,
            "extra": item.extra,
            "severity": item.severity.value,
        }
    )

    normalized = NormalizedFindingV2(
        fingerprint=_build_fingerprint(item, check_id),
        legacy_finding_id=item.finding_id,
        project_id=item.project_id,
        resource_id=f"//storage.googleapis.com/{item.bucket_name}",
        resource_type="storage_bucket",
        resource_name=item.bucket_name,
        resource_url=safe_url,
        check_id=check_id,
        legacy_control_id=item.cis_control,
        control_id=control_id,
        is_official_cis=is_official,
        category=category,
        severity=item.severity,
        title=item.title,
        description=item.description,
        static_remediation=canonical_remediation,
        evidence=item.extra,
        evidence_hash=evidence_hash,
        labels=labels,
        detected_at=_ensure_utc(item.detected_at),
        status="OPEN",
    )

    breakdown = score_finding(normalized)
    normalized.risk_score = breakdown.total_score
    normalized.risk_breakdown = breakdown
    return normalized


def normalize_v1_report(
    raw_report: dict[str, Any] | V1ScanReport,
    source_type: str = "imported_json",
) -> NormalizedScanV2:
    """Validate, normalize, deduplicate, and deterministically score a v1 scan JSON report."""
    report = raw_report if isinstance(raw_report, V1ScanReport) else V1ScanReport.model_validate(raw_report)
    cw = load_compliance_crosswalk()

    seen_fps: set[str] = set()
    normalized_findings: list[NormalizedFindingV2] = []
    counts = empty_severity_counts()

    for raw_finding in report.findings:
        nf = normalize_v1_finding(raw_finding, crosswalk=cw)
        if nf.fingerprint in seen_fps:
            continue
        seen_fps.add(nf.fingerprint)
        normalized_findings.append(nf)
        counts[nf.severity.value] += 1

    scanner_name, scanner_version = _parse_scanner_name_version(report.scan_metadata.scanner)
    partial_errors = report.scan_metadata.partial_errors or []
    status = "PARTIAL_ERROR" if partial_errors else "COMPLETED"
    buckets_scanned = report.scan_metadata.buckets_scanned or []

    return NormalizedScanV2(
        project_id=report.scan_metadata.project_id,
        scanner_name=scanner_name,
        scanner_version=scanner_version,
        started_at=_ensure_utc(report.scan_metadata.scanned_at),
        total_findings=len(normalized_findings),
        severity_counts=counts,
        status=status,
        source_type=source_type,  # type: ignore[arg-type]
        buckets_scanned=buckets_scanned,
        partial_errors=partial_errors,
        fixture_source=report.scan_metadata.fixture_source,
        findings=normalized_findings,
    )
