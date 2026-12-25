"""Unit tests covering all 7 deterministic GCS checks (including org-policy-blocked UBLA/ACL cases)."""

from scanners.gcp_storage_scanner import build_scan_report, evaluate_bucket_snapshot


def test_all_seven_checks_detected_on_fully_unhardened_bucket():
    snapshot = {
        "name": "unhardened-test-bucket",
        "labels": {"environment": "lab"},
        "uniform_bucket_level_access_enabled": False,
        "public_access_prevention": "inherited",
        "versioning_enabled": False,
        "logging": None,
        "iam_bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers", "allAuthenticatedUsers"]}
        ],
        "default_object_acl": [{"entity": "allUsers", "role": "READER"}],
    }
    findings = evaluate_bucket_snapshot(snapshot, "gcp-cspm-scanner-508611")
    check_ids = {f.finding_id.split("::")[0] for f in findings}
    assert check_ids == {
        "PUBLIC_IAM_ALL_USERS",
        "PUBLIC_IAM_ALL_AUTH_USERS",
        "LEGACY_ACL_PUBLIC",
        "UBLA_DISABLED",
        "PAP_NOT_ENFORCED",
        "VERSIONING_DISABLED",
        "LOGGING_DISABLED",
    }


def test_hardened_bucket_produces_zero_findings():
    snapshot = {
        "name": "hardened-bucket",
        "labels": {"environment": "prod", "data-classification": "confidential"},
        "uniform_bucket_level_access_enabled": True,
        "public_access_prevention": "enforced",
        "versioning_enabled": True,
        "logging": {"logBucket": "gcp-cspm-scanner-508611-cspm-access-logs"},
        "iam_bindings": [{"role": "roles/storage.objectViewer", "members": ["group:sec@example.com"]}],
        "default_object_acl": [{"entity": "allUsers", "role": "READER"}],  # ignored when UBLA=True
    }
    findings = evaluate_bucket_snapshot(snapshot, "gcp-cspm-scanner-508611")
    assert findings == []


def test_min_severity_filter_and_partial_errors_metadata():
    snapshot = {
        "name": "mixed-bucket",
        "uniform_bucket_level_access_enabled": True,
        "public_access_prevention": "inherited",
        "versioning_enabled": False,
        "logging": None,
        "iam_bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}],
    }
    findings = evaluate_bucket_snapshot(snapshot, "gcp-cspm-scanner-508611")
    report = build_scan_report(
        "gcp-cspm-scanner-508611",
        findings,
        min_severity="HIGH",
        partial_errors=["other-bucket: 403 Forbidden"],
    )
    assert report["scan_metadata"]["total_findings"] == 1
    assert report["scan_metadata"]["severity_counts"]["CRITICAL"] == 1
    assert report["scan_metadata"]["partial_errors"] == ["other-bucket: 403 Forbidden"]
