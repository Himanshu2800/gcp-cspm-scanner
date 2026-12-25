"""Tests for longitudinal scan diffing and partial-error protection."""

from core.scan_diff import compute_scan_diff


def test_7_to_3_to_0_lifecycle_and_regression():
    fps_7 = {f"fp{i}" for i in range(7)}
    fps_3 = {"fp4", "fp5", "fp6"}

    # Initial 7
    d1 = compute_scan_diff({}, fps_7, scan_completed_cleanly=True)
    assert {x.event_type for x in d1} == {"NEW"}
    state = {x.fingerprint: x.new_status for x in d1}

    # Remediate 4 -> 3 logging remaining
    d2 = compute_scan_diff(state, fps_3, scan_completed_cleanly=True)
    assert sum(1 for x in d2 if x.event_type == "RESOLVED") == 4
    assert sum(1 for x in d2 if x.event_type == "PERSISTENT") == 3
    state.update({x.fingerprint: x.new_status for x in d2})

    # Clean 0 scan
    d3 = compute_scan_diff(state, set(), scan_completed_cleanly=True)
    assert sum(1 for x in d3 if x.event_type == "RESOLVED") == 3
    state.update({x.fingerprint: x.new_status for x in d3})

    # Regression re-opens finding
    d4 = compute_scan_diff(state, {"fp0"}, scan_completed_cleanly=True)
    assert d4[0].event_type == "REOPENED"
    assert d4[0].new_status == "REOPENED"


def test_partial_scan_error_never_falsely_resolves():
    state = {"fp0": "OPEN", "fp1": "TRIAGED"}
    diff = compute_scan_diff(state, set(), scan_completed_cleanly=False)
    assert diff == []
