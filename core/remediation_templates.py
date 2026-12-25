"""Canonical template-based gcloud remediation builder and strict shlex allowlist validator.

All remediation commands surfaced by the platform MUST be built from trusted templates
or pass `validate_gcloud_bucket_command()` with zero shell metacharacters, exact
subcommand allowlisting, exact flag allowlisting, and exact bucket URI token matching.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any

# Strict GCP identifier patterns — no shell metacharacters, whitespace, or quotes.
BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")
PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
ROLE_RE = re.compile(r"^roles/[a-zA-Z0-9._-]+$")
ALLOWED_PUBLIC_PRINCIPALS = frozenset({"allUsers", "allAuthenticatedUsers"})

# Any character in this set is rejected before parsing to remove all shell-injection ambiguity.
SHELL_META_RE = re.compile(r"[;&|`$()<>\n\r\t\x00\\'\"{}*?\[\]!#~]")

# Exact subcommand allowlist — add-iam-policy-binding, set-iam-policy, rm, delete, etc. are denied.
ALLOWED_SUBCOMMANDS = frozenset(
    {
        "remove-iam-policy-binding",
        "update",
        "describe",
        "get-iam-policy",
    }
)

# Exact boolean flags permitted on `gcloud storage buckets update`.
ALLOWED_UPDATE_BOOL_FLAGS = frozenset(
    {
        "--uniform-bucket-level-access",
        "--public-access-prevention",
        "--versioning",
    }
)


@dataclass(frozen=True)
class CommandValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    parsed_tokens: list[str] = field(default_factory=list)


def is_valid_bucket_name(name: str) -> bool:
    return bool(BUCKET_NAME_RE.match(name)) and ".." not in name


def is_valid_project_id(project_id: str) -> bool:
    return bool(PROJECT_ID_RE.match(project_id))


def build_canonical_remediation(
    check_id: str,
    bucket_name: str,
    project_id: str,
    evidence: dict[str, Any] | None = None,
) -> str:
    """Build a deterministic, injection-free remediation command strictly from templates.

    Never echoes untrusted `remediation` text from imported JSON reports.
    """
    ev = evidence or {}
    if not is_valid_bucket_name(bucket_name) or not is_valid_project_id(project_id):
        raise ValueError(f"Invalid bucket name or project ID for remediation template: {bucket_name!r}, {project_id!r}")

    target_uri = f"gs://{bucket_name}"

    if check_id == "PUBLIC_IAM_ALL_USERS":
        role = str(ev.get("role") or "")
        if not ROLE_RE.match(role):
            return f"gcloud storage buckets get-iam-policy {target_uri} --project={project_id}"
        return (
            f"gcloud storage buckets remove-iam-policy-binding {target_uri} "
            f"--member=allUsers --role={role} --project={project_id}"
        )

    if check_id == "PUBLIC_IAM_ALL_AUTH_USERS":
        role = str(ev.get("role") or "")
        if not ROLE_RE.match(role):
            return f"gcloud storage buckets get-iam-policy {target_uri} --project={project_id}"
        return (
            f"gcloud storage buckets remove-iam-policy-binding {target_uri} "
            f"--member=allAuthenticatedUsers --role={role} --project={project_id}"
        )

    if check_id in ("LEGACY_ACL_PUBLIC", "UBLA_DISABLED"):
        return f"gcloud storage buckets update {target_uri} --uniform-bucket-level-access --project={project_id}"

    if check_id == "PAP_NOT_ENFORCED":
        return f"gcloud storage buckets update {target_uri} --public-access-prevention --project={project_id}"

    if check_id == "VERSIONING_DISABLED":
        return f"gcloud storage buckets update {target_uri} --versioning --project={project_id}"

    if check_id == "LOGGING_DISABLED":
        log_bucket = f"{project_id}-cspm-access-logs"
        if not is_valid_bucket_name(log_bucket):
            return f"gcloud storage buckets describe {target_uri} --project={project_id}"
        return (
            f"gcloud storage buckets update {target_uri} "
            f"--log-bucket=gs://{log_bucket} --project={project_id}"
        )

    return f"gcloud storage buckets describe {target_uri} --project={project_id}"


def validate_gcloud_bucket_command(
    command: str,
    expected_bucket_name: str,
    expected_project_id: str | None = None,
    allowed_check_id: str | None = None,
) -> CommandValidationResult:
    """Strictly parse with shlex and validate exact subcommand, target token, and flags."""
    errors: list[str] = []
    cmd = command.strip()

    if not cmd:
        return CommandValidationResult(valid=False, errors=["Command is empty."])

    if SHELL_META_RE.search(cmd):
        return CommandValidationResult(
            valid=False,
            errors=["Command contains forbidden shell metacharacters or control characters."],
        )

    if not is_valid_bucket_name(expected_bucket_name):
        return CommandValidationResult(
            valid=False,
            errors=[f"Expected bucket name '{expected_bucket_name}' is invalid."],
        )

    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError as exc:
        return CommandValidationResult(valid=False, errors=[f"shlex parse error: {exc}"])

    if len(tokens) < 5:
        return CommandValidationResult(valid=False, errors=["Command has too few tokens."], parsed_tokens=tokens)

    if tokens[:3] != ["gcloud", "storage", "buckets"]:
        return CommandValidationResult(
            valid=False,
            errors=["Command must start with exact tokens: gcloud storage buckets."],
            parsed_tokens=tokens,
        )

    subcmd = tokens[3]
    if subcmd not in ALLOWED_SUBCOMMANDS:
        return CommandValidationResult(
            valid=False,
            errors=[f"Subcommand '{subcmd}' is not in exact allowlist {sorted(ALLOWED_SUBCOMMANDS)}."],
            parsed_tokens=tokens,
        )

    expected_uri = f"gs://{expected_bucket_name}"
    if tokens[4] != expected_uri:
        return CommandValidationResult(
            valid=False,
            errors=[f"Target URI token mismatch: expected exact '{expected_uri}', got '{tokens[4]}'."],
            parsed_tokens=tokens,
        )

    # Strictly parse remaining flags — only allowlisted flags, no extra positional args.
    seen_flags: dict[str, str | None] = {}
    for tok in tokens[5:]:
        if not tok.startswith("--"):
            errors.append(f"Unexpected positional argument '{tok}'.")
            continue

        if "=" in tok:
            flag, value = tok.split("=", 1)
            if not value:
                errors.append(f"Flag '{flag}' has empty value.")
                continue
        else:
            flag, value = tok, None

        if flag in seen_flags:
            errors.append(f"Duplicate flag '{flag}' is not allowed.")
            continue
        seen_flags[flag] = value

    # Validate flag allowlist per subcommand
    if subcmd in ("describe", "get-iam-policy"):
        allowed_keys = {"--project"}
        extra = set(seen_flags) - allowed_keys
        if extra:
            errors.append(f"Disallowed flags for '{subcmd}': {sorted(extra)}.")

    elif subcmd == "remove-iam-policy-binding":
        allowed_keys = {"--member", "--role", "--project"}
        extra = set(seen_flags) - allowed_keys
        if extra:
            errors.append(f"Disallowed flags for 'remove-iam-policy-binding': {sorted(extra)}.")
        member = seen_flags.get("--member")
        role = seen_flags.get("--role")
        if member not in ALLOWED_PUBLIC_PRINCIPALS:
            errors.append(f"Flag '--member' must be one of {sorted(ALLOWED_PUBLIC_PRINCIPALS)}.")
        if not role or not ROLE_RE.match(role):
            errors.append("Flag '--role' must match ^roles/[a-zA-Z0-9._-]+$.")

    elif subcmd == "update":
        allowed_keys = set(ALLOWED_UPDATE_BOOL_FLAGS) | {"--log-bucket", "--project"}
        extra = set(seen_flags) - allowed_keys
        if extra:
            errors.append(f"Disallowed flags for 'update': {sorted(extra)}.")
        for bflag in ALLOWED_UPDATE_BOOL_FLAGS:
            if bflag in seen_flags and seen_flags[bflag] is not None:
                errors.append(f"Flag '{bflag}' must be a bare boolean flag without '=value'.")
        if "--log-bucket" in seen_flags:
            lb_val = seen_flags["--log-bucket"] or ""
            if not lb_val.startswith("gs://") or not is_valid_bucket_name(lb_val[5:]):
                errors.append("Flag '--log-bucket' must be a valid gs://<bucket> URI.")
        hardening_present = (set(seen_flags) - {"--project"})
        if not hardening_present:
            errors.append("Subcommand 'update' must include at least one allowlisted hardening flag.")

    # Validate --project if provided
    if "--project" in seen_flags:
        proj = seen_flags["--project"] or ""
        if not is_valid_project_id(proj):
            errors.append(f"Invalid '--project' value '{proj}'.")
        elif expected_project_id and proj != expected_project_id:
            errors.append(f"Project mismatch: expected '{expected_project_id}', got '{proj}'.")

    # Optional binding check between command and finding check_id
    if allowed_check_id == "PUBLIC_IAM_ALL_USERS" and subcmd != "get-iam-policy":
        if subcmd != "remove-iam-policy-binding" or seen_flags.get("--member") != "allUsers":
            errors.append("Check PUBLIC_IAM_ALL_USERS requires remove-iam-policy-binding --member=allUsers.")
    elif allowed_check_id == "PUBLIC_IAM_ALL_AUTH_USERS" and subcmd != "get-iam-policy":
        if subcmd != "remove-iam-policy-binding" or seen_flags.get("--member") != "allAuthenticatedUsers":
            errors.append("Check PUBLIC_IAM_ALL_AUTH_USERS requires remove-iam-policy-binding --member=allAuthenticatedUsers.")
    elif allowed_check_id in ("UBLA_DISABLED", "LEGACY_ACL_PUBLIC"):
        if subcmd != "update" or "--uniform-bucket-level-access" not in seen_flags:
            errors.append(f"Check {allowed_check_id} requires update --uniform-bucket-level-access.")
    elif allowed_check_id == "PAP_NOT_ENFORCED":
        if subcmd != "update" or "--public-access-prevention" not in seen_flags:
            errors.append("Check PAP_NOT_ENFORCED requires update --public-access-prevention.")
    elif allowed_check_id == "VERSIONING_DISABLED":
        if subcmd != "update" or "--versioning" not in seen_flags:
            errors.append("Check VERSIONING_DISABLED requires update --versioning.")
    elif allowed_check_id == "LOGGING_DISABLED" and subcmd != "describe":
        if subcmd != "update" or "--log-bucket" not in seen_flags:
            errors.append("Check LOGGING_DISABLED requires update --log-bucket=gs://<bucket>.")

    return CommandValidationResult(valid=len(errors) == 0, errors=errors, parsed_tokens=tokens)
