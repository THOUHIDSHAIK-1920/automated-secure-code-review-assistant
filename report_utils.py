from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd


REPORT_COLUMNS = [
    "category",
    "severity",
    "confidence",
    "file",
    "line",
    "rule_id",
    "issue",
    "recommendation",
    "tool",
    "cwe",
    "language",
]


def findings_to_dataframe(
    scan_report: dict[str, Any],
) -> pd.DataFrame:
    """Convert scanner findings into a readable pandas table."""

    findings = scan_report.get("findings", [])

    if not findings:
        return pd.DataFrame(columns=REPORT_COLUMNS)

    dataframe = pd.DataFrame(findings)

    for column in REPORT_COLUMNS:
        if column not in dataframe.columns:
            dataframe[column] = ""

    return dataframe[REPORT_COLUMNS]


def save_json_report(
    data: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Save a dictionary as a formatted JSON report."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8",
    )

    return path


def save_csv_report(
    scan_report: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Save scanner findings as a CSV report."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    dataframe = findings_to_dataframe(scan_report)
    dataframe.to_csv(path, index=False, encoding="utf-8")

    return path


def create_summary_report(
    scan_report: dict[str, Any],
    policy_result: dict[str, Any],
) -> dict[str, Any]:
    """Create one combined dashboard/report summary."""

    return {
        "project_target": scan_report.get("target", "Unknown"),
        "scan_time": scan_report.get(
            "scanned_at",
            datetime.now().isoformat(),
        ),
        "files_scanned": scan_report.get("files_scanned", 0),
        "total_findings": policy_result.get("total_findings", 0),
        "security_score": policy_result.get("security_score", 100),
        "decision": policy_result.get("decision", "PASS"),
        "review_status": policy_result.get(
            "review_status",
            "APPROVED",
        ),
        "ci_status": policy_result.get(
            "ci_status",
            "BUILD ALLOWED",
        ),
        "critical_issues": policy_result.get(
            "severity_counts",
            {},
        ).get("CRITICAL", 0),
        "high_issues": policy_result.get(
            "severity_counts",
            {},
        ).get("HIGH", 0),
        "medium_issues": policy_result.get(
            "severity_counts",
            {},
        ).get("MEDIUM", 0),
        "low_issues": policy_result.get(
            "severity_counts",
            {},
        ).get("LOW", 0),
        "secrets_detected": policy_result.get("secret_count", 0),
        "dependency_issues": policy_result.get(
            "dependency_count",
            0,
        ),
        "source_code_issues": policy_result.get(
            "source_code_count",
            0,
        ),
        "reasons": policy_result.get("reasons", []),
        "tool_status": scan_report.get("tool_status", {}),
    }


def export_all_reports(
    scan_report: dict[str, Any],
    policy_result: dict[str, Any],
    output_directory: str | Path = "reports",
) -> dict[str, str]:
    """Create JSON, CSV and summary reports together."""

    output_dir = Path(output_directory)
    output_dir.mkdir(parents=True, exist_ok=True)

    summary = create_summary_report(
        scan_report,
        policy_result,
    )

    scan_json = save_json_report(
        scan_report,
        output_dir / "latest_scan.json",
    )

    policy_json = save_json_report(
        policy_result,
        output_dir / "policy_result.json",
    )

    summary_json = save_json_report(
        summary,
        output_dir / "security_summary.json",
    )

    findings_csv = save_csv_report(
        scan_report,
        output_dir / "security_findings.csv",
    )

    return {
        "scan_json": str(scan_json),
        "policy_json": str(policy_json),
        "summary_json": str(summary_json),
        "findings_csv": str(findings_csv),
    }