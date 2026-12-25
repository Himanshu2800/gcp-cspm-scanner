"""Dashboard metrics, compliance summaries, and downloadable JSON/Markdown reports."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import (
    AIAnalysisRecord,
    ComplianceControl,
    FindingRecord,
    Resource,
    Scan,
)


def build_dashboard_metrics(db: Session, project_id: str) -> dict[str, Any]:
    scans = db.scalars(
        select(Scan).where(Scan.project_id == project_id).order_by(Scan.started_at.asc())
    ).all()
    findings = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == project_id)
    ).all()
    resources_count = len(
        db.scalars(select(Resource).where(Resource.project_id == project_id)).all()
    )
    controls = db.scalars(select(ComplianceControl)).all()

    open_findings = [f for f in findings if f.status != "RESOLVED"]
    resolved_findings = [f for f in findings if f.status == "RESOLVED"]

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in open_findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    avg_risk = round(sum(f.risk_score for f in open_findings) / len(open_findings), 1) if open_findings else 0.0

    failing_controls = {f.control_id for f in open_findings}
    total_controls = len(controls) or 1
    passing_controls = sum(1 for c in controls if c.control_id not in failing_controls)
    compliance_pct = round((passing_controls / total_controls) * 100.0, 1)

    top_findings = sorted(open_findings, key=lambda x: x.risk_score, reverse=True)[:5]

    return {
        "project_id": project_id,
        "summary": {
            "open_findings": len(open_findings),
            "resolved_findings": len(resolved_findings),
            "critical_findings": severity_counts["CRITICAL"],
            "high_findings": severity_counts["HIGH"],
            "average_risk_score": avg_risk,
            "compliance_pct": compliance_pct,
            "resources_scanned": resources_count,
            "total_scans": len(scans),
        },
        "severity_counts": severity_counts,
        "posture_trend": [
            {
                "scan_id": s.scan_id,
                "label": s.started_at.strftime("%b %d"),
                "scanned_at": s.started_at.isoformat(),
                "total_findings": s.total_findings,
                "critical": (s.severity_counts or {}).get("CRITICAL", 0),
                "high": (s.severity_counts or {}).get("HIGH", 0),
                "medium": (s.severity_counts or {}).get("MEDIUM", 0),
                "low": (s.severity_counts or {}).get("LOW", 0),
                "fixture_source": s.fixture_source,
            }
            for s in scans
        ],
        "top_risk_findings": [
            {
                "id": f.id,
                "legacy_finding_id": f.legacy_finding_id,
                "resource_name": f.resource_name,
                "severity": f.severity,
                "control_id": f.control_id,
                "is_official_cis": f.is_official_cis,
                "risk_score": f.risk_score,
                "status": f.status,
                "title": f.title,
            }
            for f in top_findings
        ],
    }


def build_compliance_matrix(db: Session, project_id: str) -> list[dict[str, Any]]:
    controls = db.scalars(select(ComplianceControl).order_by(ComplianceControl.is_official_cis.desc(), ComplianceControl.control_id)).all()
    open_findings = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == project_id, FindingRecord.status != "RESOLVED")
    ).all()
    resolved_findings = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == project_id, FindingRecord.status == "RESOLVED")
    ).all()

    matrix: list[dict[str, Any]] = []
    for ctrl in controls:
        ctrl_open = [f for f in open_findings if f.control_id == ctrl.control_id]
        ctrl_resolved = [f for f in resolved_findings if f.control_id == ctrl.control_id]
        matrix.append(
            {
                "control_id": ctrl.control_id,
                "benchmark_name": ctrl.benchmark_name,
                "benchmark_version": ctrl.benchmark_version,
                "title": ctrl.title,
                "is_official_cis": ctrl.is_official_cis,
                "description": ctrl.description,
                "crosswalk_refs": ctrl.crosswalk_refs,
                "status": "FAIL" if ctrl_open else "PASS",
                "open_count": len(ctrl_open),
                "resolved_count": len(ctrl_resolved),
            }
        )
    return matrix


def export_report(db: Session, project_id: str, fmt: str = "markdown") -> dict[str, Any]:
    metrics = build_dashboard_metrics(db, project_id)
    findings = db.scalars(
        select(FindingRecord).where(FindingRecord.project_id == project_id).order_by(FindingRecord.risk_score.desc())
    ).all()
    latest_analyses = {}
    for f in findings:
        latest = db.scalars(
            select(AIAnalysisRecord).where(AIAnalysisRecord.finding_id == f.id).order_by(AIAnalysisRecord.created_at.desc())
        ).first()
        if latest:
            latest_analyses[f.id] = latest.analysis_json

    if fmt == "json":
        return {
            "format": "json",
            "filename": f"{project_id}-cspm-report.json",
            "content": {
                "metrics": metrics,
                "findings": [
                    {
                        "id": f.id,
                        "legacy_finding_id": f.legacy_finding_id,
                        "resource_name": f.resource_name,
                        "severity": f.severity,
                        "risk_score": f.risk_score,
                        "control_id": f.control_id,
                        "is_official_cis": f.is_official_cis,
                        "status": f.status,
                        "title": f.title,
                        "description": f.description,
                        "ai_analysis": latest_analyses.get(f.id),
                    }
                    for f in findings
                ],
            },
        }

    s = metrics["summary"]
    lines = [
        f"# GCP-CSPM AI Security Posture Report — `{project_id}`",
        "",
        "## Executive Summary",
        f"- **Open findings:** {s['open_findings']} (Critical: {s['critical_findings']}, High: {s['high_findings']})",
        f"- **Resolved findings:** {s['resolved_findings']}",
        f"- **Average open risk score:** {s['average_risk_score']}/100",
        f"- **Control pass rate:** {s['compliance_pct']}%",
        f"- **Total scans recorded:** {s['total_scans']}",
        "",
        "## Posture Trend",
        "| Date | Total | Critical | High | Medium | Low | Source |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for pt in metrics["posture_trend"]:
        lines.append(
            f"| {pt['label']} | {pt['total_findings']} | {pt['critical']} | {pt['high']} | {pt['medium']} | {pt['low']} | {pt['fixture_source'] or 'live'} |"
        )
    lines.extend(["", "## Findings Inventory"])
    for f in findings:
        lines.append(
            f"### `{f.legacy_finding_id}` — {f.severity} ({f.risk_score}/100) · Status: `{f.status}`"
        )
        lines.append(f"- **Control:** `{f.control_id}` ({'Official CIS' if f.is_official_cis else 'Extended Best Practice'})")
        lines.append(f"- **Verified Description:** {f.description}")
        if f.id in latest_analyses:
            ai = latest_analyses[f.id]
            lines.append(f"- **AI Explanation ({ai.get('provider')}):** {ai.get('why_dangerous')}")
        lines.append("")

    return {
        "format": "markdown",
        "filename": f"{project_id}-cspm-report.md",
        "content": "\n".join(lines),
    }
