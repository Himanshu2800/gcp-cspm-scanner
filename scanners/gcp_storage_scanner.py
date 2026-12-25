"""Deterministic GCP Cloud Storage CSPM scanner (7 checks).

Reference implementation aligned to the documented v1 JSON schema in README.md.
If you have your original local scanners/gcp_storage_scanner.py on your workstation,
you can drop it in directly as long as it outputs the same v1 JSON format and exposes
`scan_project(project_id)`.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from scanners.base import BaseScanner

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

FINDING_META: dict[str, dict[str, str]] = {
    "PUBLIC_IAM_ALL_USERS": {
        "severity": "CRITICAL",
        "cis_control": "CIS-GCP-5.1",
        "title": "Bucket IAM grants public access via 'allUsers'",
    },
    "PUBLIC_IAM_ALL_AUTH_USERS": {
        "severity": "HIGH",
        "cis_control": "CIS-GCP-5.1",
        "title": "Bucket IAM grants broad access via 'allAuthenticatedUsers'",
    },
    "LEGACY_ACL_PUBLIC": {
        "severity": "HIGH",
        "cis_control": "CIS-GCP-5.2",
        "title": "Legacy default object ACL grants public access",
    },
    "UBLA_DISABLED": {
        "severity": "MEDIUM",
        "cis_control": "CIS-GCP-5.2",
        "title": "Uniform Bucket-Level Access (UBLA) is disabled",
    },
    "PAP_NOT_ENFORCED": {
        "severity": "MEDIUM",
        "cis_control": "CIS-GCP-5.3",
        "title": "Public Access Prevention (PAP) is not enforced",
    },
    "VERSIONING_DISABLED": {
        "severity": "LOW",
        "cis_control": "CIS-GCP-5.4",
        "title": "Object versioning is disabled",
    },
    "LOGGING_DISABLED": {
        "severity": "LOW",
        "cis_control": "CIS-GCP-5.5",
        "title": "Bucket access logging is disabled",
    },
}

PUBLIC_PRINCIPALS = ("allUsers", "allAuthenticatedUsers")


@dataclass
class Finding:
    finding_id: str
    bucket_name: str
    project_id: str
    severity: str
    cis_control: str
    title: str
    description: str
    remediation: str
    resource_url: str
    detected_at: str
    extra: dict[str, Any] = field(default_factory=dict)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_finding(
    check_id: str,
    bucket_name: str,
    project_id: str,
    description: str,
    remediation: str,
    extra: dict[str, Any] | None = None,
) -> Finding:
    meta = FINDING_META[check_id]
    return Finding(
        finding_id=f"{check_id}::{bucket_name}",
        bucket_name=bucket_name,
        project_id=project_id,
        severity=meta["severity"],
        cis_control=meta["cis_control"],
        title=meta["title"],
        description=description,
        remediation=remediation,
        resource_url=f"https://console.cloud.google.com/storage/browser/{bucket_name}",
        detected_at=_now_iso(),
        extra=extra or {},
    )


def evaluate_bucket_snapshot(snapshot: dict[str, Any], project_id: str) -> list[Finding]:
    """Evaluate all 7 deterministic checks on a single bucket configuration snapshot."""
    bucket_name = snapshot["name"]
    labels = snapshot.get("labels") or {}
    ubla_enabled = bool(snapshot.get("uniform_bucket_level_access_enabled", False))
    pap = snapshot.get("public_access_prevention") or "inherited"
    versioning_enabled = bool(snapshot.get("versioning_enabled", False))
    logging_cfg = snapshot.get("logging")
    iam_bindings: list[dict[str, Any]] = snapshot.get("iam_bindings") or []
    legacy_acls: list[dict[str, Any]] = snapshot.get("default_object_acl") or []

    findings: list[Finding] = []

    # 1 & 2. IAM bindings for allUsers / allAuthenticatedUsers
    for binding in iam_bindings:
        role = binding.get("role", "unknown")
        members = binding.get("members") or []
        if "allUsers" in members:
            findings.append(
                _make_finding(
                    "PUBLIC_IAM_ALL_USERS",
                    bucket_name,
                    project_id,
                    f"The role '{role}' is bound to 'allUsers', exposing bucket objects to anyone on the internet.",
                    (
                        f"gcloud storage buckets remove-iam-policy-binding gs://{bucket_name} "
                        f"--member=allUsers --role={role} --project={project_id}"
                    ),
                    extra={
                        "role": role,
                        "principal": "allUsers",
                        "uniform_bucket_level_access_enabled": ubla_enabled,
                        "public_access_prevention": pap,
                        "labels": labels,
                    },
                )
            )
        if "allAuthenticatedUsers" in members:
            findings.append(
                _make_finding(
                    "PUBLIC_IAM_ALL_AUTH_USERS",
                    bucket_name,
                    project_id,
                    f"The role '{role}' is bound to 'allAuthenticatedUsers', exposing the bucket to any Google account.",
                    (
                        f"gcloud storage buckets remove-iam-policy-binding gs://{bucket_name} "
                        f"--member=allAuthenticatedUsers --role={role} --project={project_id}"
                    ),
                    extra={
                        "role": role,
                        "principal": "allAuthenticatedUsers",
                        "uniform_bucket_level_access_enabled": ubla_enabled,
                        "public_access_prevention": pap,
                        "labels": labels,
                    },
                )
            )

    # 3. Uniform Bucket-Level Access disabled
    if not ubla_enabled:
        findings.append(
            _make_finding(
                "UBLA_DISABLED",
                bucket_name,
                project_id,
                "Uniform Bucket-Level Access is disabled; legacy ACLs can conflict with IAM policies.",
                f"gcloud storage buckets update gs://{bucket_name} --uniform-bucket-level-access --project={project_id}",
                extra={"uniform_bucket_level_access_enabled": False, "labels": labels},
            )
        )

        # 4. Legacy ACL public grants (only evaluated when UBLA is OFF)
        for entry in legacy_acls:
            entity = entry.get("entity", "")
            role = entry.get("role", "READER")
            if entity in PUBLIC_PRINCIPALS:
                findings.append(
                    _make_finding(
                        "LEGACY_ACL_PUBLIC",
                        bucket_name,
                        project_id,
                        f"Legacy default object ACL grants '{role}' to '{entity}'.",
                        (
                            f"gcloud storage buckets update gs://{bucket_name} "
                            f"--uniform-bucket-level-access --project={project_id}"
                        ),
                        extra={"entity": entity, "role": role, "labels": labels},
                    )
                )

    # 5. Public Access Prevention not enforced
    if pap != "enforced":
        findings.append(
            _make_finding(
                "PAP_NOT_ENFORCED",
                bucket_name,
                project_id,
                f"Bucket public_access_prevention is '{pap}' instead of 'enforced'.",
                f"gcloud storage buckets update gs://{bucket_name} --public-access-prevention --project={project_id}",
                extra={"public_access_prevention": pap, "labels": labels},
            )
        )

    # 6. Object versioning disabled
    if not versioning_enabled:
        findings.append(
            _make_finding(
                "VERSIONING_DISABLED",
                bucket_name,
                project_id,
                "Bucket versioning_enabled is False; accidental deletion or overwrite cannot be undone.",
                f"gcloud storage buckets update gs://{bucket_name} --versioning --project={project_id}",
                extra={"versioning_enabled": False, "labels": labels},
            )
        )

    # 7. Access logging disabled
    if not logging_cfg or not logging_cfg.get("logBucket"):
        findings.append(
            _make_finding(
                "LOGGING_DISABLED",
                bucket_name,
                project_id,
                "No logging destination bucket is configured on this bucket.",
                (
                    f"gcloud storage buckets update gs://{bucket_name} "
                    f"--log-bucket=gs://{project_id}-cspm-access-logs --project={project_id}"
                ),
                extra={"logging": None, "labels": labels},
            )
        )

    return findings


def build_scan_report(
    project_id: str,
    findings: Iterable[Finding],
    scanner_label: str = "gcs-public-bucket-scanner v1.0",
    scanned_at: str | None = None,
    min_severity: str = "LOW",
    partial_errors: list[str] | None = None,
    buckets_scanned: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble the v1 JSON scan report contract."""
    threshold = SEVERITY_ORDER[min_severity.upper()]
    filtered = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in filtered:
        if f.severity in counts:
            counts[f.severity] += 1

    metadata: dict[str, Any] = {
        "project_id": project_id,
        "scanner": scanner_label,
        "scanned_at": scanned_at or _now_iso(),
        "total_findings": len(filtered),
        "severity_counts": counts,
    }
    if partial_errors:
        metadata["partial_errors"] = partial_errors
    if buckets_scanned is not None:
        metadata["buckets_scanned"] = buckets_scanned

    return {
        "scan_metadata": metadata,
        "findings": [asdict(f) for f in filtered],
    }


def _collect_bucket_snapshot(bucket: Any) -> dict[str, Any]:
    """Read metadata-only fields from a google.cloud.storage.Bucket object."""
    policy = bucket.get_iam_policy(requested_policy_version=3)
    iam_bindings = [{"role": b["role"], "members": list(b["members"])} for b in policy.bindings]

    iam_cfg = bucket.iam_configuration
    ubla_enabled = bool(getattr(iam_cfg, "uniform_bucket_level_access_enabled", False))
    pap = getattr(iam_cfg, "public_access_prevention", "inherited") or "inherited"

    legacy_acls: list[dict[str, Any]] = []
    if not ubla_enabled:
        bucket.default_object_acl.reload()
        for entry in bucket.default_object_acl:
            legacy_acls.append({"entity": entry.get("entity", ""), "role": entry.get("role", "")})

    return {
        "name": bucket.name,
        "labels": dict(bucket.labels or {}),
        "uniform_bucket_level_access_enabled": ubla_enabled,
        "public_access_prevention": pap,
        "versioning_enabled": bool(bucket.versioning_enabled),
        "logging": bucket.logging,
        "iam_bindings": iam_bindings,
        "default_object_acl": legacy_acls,
    }


class GCPStorageScanner(BaseScanner):
    scanner_name = "gcs-public-bucket-scanner"
    scanner_version = "v1.0"

    def scan_project(self, project_id: str, min_severity: str = "LOW") -> dict[str, Any]:
        from core.cloud_client import get_storage_client

        client = get_storage_client(project_id)
        all_findings: list[Finding] = []
        partial_errors: list[str] = []
        buckets_scanned: list[str] = []

        for bucket in client.list_buckets(project=project_id):
            buckets_scanned.append(bucket.name)
            try:
                snapshot = _collect_bucket_snapshot(bucket)
                all_findings.extend(evaluate_bucket_snapshot(snapshot, project_id))
            except Exception as exc:  # noqa: BLE001 — record per-bucket error so scan diff won't falsely resolve
                partial_errors.append(f"{bucket.name}: {exc}")

        return build_scan_report(
            project_id=project_id,
            findings=all_findings,
            scanner_label=f"{self.scanner_name} {self.scanner_version}",
            min_severity=min_severity,
            partial_errors=partial_errors or None,
            buckets_scanned=buckets_scanned,
        )


def scan_project(project_id: str, min_severity: str = "LOW") -> dict[str, Any]:
    """Module-level convenience wrapper used by the FastAPI scan service."""
    return GCPStorageScanner().scan_project(project_id, min_severity=min_severity)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan GCP Cloud Storage buckets against CIS & best practices.")
    parser.add_argument("--project", required=True, help="Target GCP project ID")
    parser.add_argument("--output", help="Path to write JSON findings report")
    parser.add_argument(
        "--min-severity",
        default="LOW",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum finding severity to report",
    )
    args = parser.parse_args(argv)

    report = scan_project(args.project, min_severity=args.min_severity)
    rendered = json.dumps(report, indent=2)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered + "\n")
    else:
        print(rendered)

    counts = report["scan_metadata"]["severity_counts"]
    if counts["CRITICAL"] > 0 or counts["HIGH"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
