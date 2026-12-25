"""Server-side remediation commands. Text supplied in a scan report is never used."""

from __future__ import annotations

import re

BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]")
PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
ROLE_RE = re.compile(r"(projects/[a-z0-9-]+/|organizations/[0-9]+/)?roles/[A-Za-z0-9_.]+")


def build_remediation(check_id: str, bucket: str, project_id: str, role: str = "") -> str:
    if not BUCKET_RE.fullmatch(bucket) or not PROJECT_RE.fullmatch(project_id):
        raise ValueError("Invalid bucket or project name in scan report")
    base = "gcloud storage buckets"
    target = f"gs://{bucket}"
    project = f"--project={project_id}"
    flags = {
        "UBLA_DISABLED": "--uniform-bucket-level-access",
        "LEGACY_ACL_PUBLIC": "--uniform-bucket-level-access",
        "PAP_NOT_ENFORCED": "--public-access-prevention",
        "VERSIONING_DISABLED": "--versioning",
        "LOGGING_DISABLED": f"--log-bucket=gs://{project_id}-cspm-access-logs",
    }
    members = {"PUBLIC_IAM_ALL_USERS": "allUsers", "PUBLIC_IAM_ALL_AUTH_USERS": "allAuthenticatedUsers"}
    if check_id in members and ROLE_RE.fullmatch(role):
        return f"{base} remove-iam-policy-binding {target} --member={members[check_id]} --role={role} {project}"
    if check_id in flags:
        return f"{base} update {target} {flags[check_id]} {project}"
    return f"{base} describe {target} {project}"
