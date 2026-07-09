import argparse
import json
import sys
from google.cloud import storage

FINDING_META = {
    "allUsers": {
        "severity": "CRITICAL",
        "cis_control": "CIS-GCP-5.1",
        "title": "Bucket is publicly accessible via allUsers",
        "remediation": "Remove the allUsers IAM binding"
    },
    "allAuthenticatedUsers": {
        "severity": "HIGH",
        "cis_control": "CIS-GCP-5.1",
        "title": "IAM grants allAuthenticatedUsers",
        "remediation": "Remove the allAuthenticatedUsers IAM binding"
    },
    "ubla_disabled": {
        "severity": "MEDIUM",
        "cis_control": "CIS-GCP-5.2",
        "title": "Uniform Bucket-Level Access disabled",
        "remediation": "Enable Uniform Bucket-Level Access"
    },
    "pap_disabled": {
        "severity": "MEDIUM",
        "cis_control": "CIS-GCP-5.3",
        "title": "Public Access Prevention not enforced",
        "remediation": "Enforce Public Access Prevention to override public IAM permissions and ACLs"
    },
    "versioning_disabled": {
        "severity": "LOW",
        "cis_control": "CIS-GCP-5.4",
        "title": "Object versioning disabled",
        "remediation": "Enable Object Versioning on the bucket"
    },
    "logging_disabled": {
        "severity": "LOW",
        "cis_control": "CIS-GCP-5.5",
        "title": "Bucket access logging disabled",
        "remediation": "Enable Cloud Storage Usage Logs and Data Access Audit Logs"
    },
}


def get_bucket_iam_policy(bucket):
    return bucket.get_iam_policy(requested_policy_version=1)


def check_public_access(bucket):
    policy = get_bucket_iam_policy(bucket)
    for binding in policy.bindings:
        if "allUsers" in binding["members"]:
            return {
                "finding_id": f"PUBLIC_IAM_ALL_USERS::{bucket.name}",
                **FINDING_META["allUsers"]
            }
    return None


def check_public_authenticated_access(bucket):
    policy = get_bucket_iam_policy(bucket)
    for binding in policy.bindings:
        if "allAuthenticatedUsers" in binding["members"]:
            return {
                "finding_id": f"PUBLIC_IAM_ALL_AUTHENTICATED_USERS::{bucket.name}",
                **FINDING_META["allAuthenticatedUsers"]
            }
    return None


def check_ubla(bucket):
    if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
        return {
            "finding_id": f"UBLA_DISABLED::{bucket.name}",
            **FINDING_META["ubla_disabled"]
        }
    return None


def check_pap(bucket):
    if bucket.iam_configuration.public_access_prevention != "enforced":
        return {
            "finding_id": f"PAP_DISABLED::{bucket.name}",
            **FINDING_META["pap_disabled"]
        }
    return None


def check_versioning(bucket):
    if not bucket.versioning_enabled:
        return {
            "finding_id": f"VERSIONING_DISABLED::{bucket.name}",
            **FINDING_META["versioning_disabled"]
        }
    return None


def check_logging(bucket):
    if not bucket._properties.get("logging"):
        return {
            "finding_id": f"LOGGING_DISABLED::{bucket.name}",
            **FINDING_META["logging_disabled"]
        }
    return None


def scan_bucket(bucket):
    findings = []

    checks = [
        check_public_access,
        check_public_authenticated_access,
        check_ubla,
        check_pap,
        check_versioning,
        check_logging,
    ]

    for check in checks:
        finding = check(bucket)
        if finding is not None:
            findings.append(finding)

    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GCP Cloud Storage CSPM Scanner")

    parser.add_argument(
        "--project",
        required=True,
        help="GCP project ID to scan"
    )

    parser.add_argument(
        "--output",
        default="findings.json",
        help="Output file to save findings (default: findings.json)"
    )

    parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="LOW",
        help="Minimum severity of findings to include (default: LOW)"
    )

    args = parser.parse_args()

    severity_order = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    client = storage.Client(project=args.project)
    buckets = list(client.list_buckets())

    findings = []

    for bucket in buckets:
        findings.extend(scan_bucket(bucket))

    findings = [
        finding for finding in findings
        if severity_order[finding["severity"]] >= severity_order[args.min_severity]
    ]

    print(json.dumps(findings, indent=4))

    with open(args.output, "w") as f:
        json.dump(findings, f, indent=4)
    sys.exit(1 if findings else 0)