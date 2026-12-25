"""Deterministic scan-to-scan diff engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class DiffItem:
    fingerprint: str
    event_type: str  # NEW | PERSISTENT | RESOLVED | REOPENED
    previous_status: str | None
    new_status: str


def compute_scan_diff(
    existing_by_fp: dict[str, str],
    current_fps: Iterable[str],
    scan_completed_cleanly: bool,
) -> list[DiffItem]:
    """Compute lifecycle transitions between existing DB state and a new scan.

    Safety rule: If `scan_completed_cleanly` is False (e.g., transient GCP 429/500),
    absent findings MUST NOT be marked RESOLVED.
    """
    current_set = set(current_fps)
    transitions: list[DiffItem] = []

    for fp in sorted(current_set):
        prev = existing_by_fp.get(fp)
        if prev is None:
            transitions.append(DiffItem(fp, "NEW", None, "OPEN"))
        elif prev == "RESOLVED":
            transitions.append(DiffItem(fp, "REOPENED", prev, "REOPENED"))
        elif prev == "ACCEPTED_RISK":
            transitions.append(DiffItem(fp, "PERSISTENT", prev, "ACCEPTED_RISK"))
        else:
            transitions.append(DiffItem(fp, "PERSISTENT", prev, prev))

    if scan_completed_cleanly:
        for fp, prev in sorted(existing_by_fp.items()):
            if fp not in current_set and prev not in ("RESOLVED", "ACCEPTED_RISK"):
                transitions.append(DiffItem(fp, "RESOLVED", prev, "RESOLVED"))

    return transitions
