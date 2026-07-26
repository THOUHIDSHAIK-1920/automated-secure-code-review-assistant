from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


SEVERITY_PENALTIES = {
    "CRITICAL": 30,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 2,
}


def evaluate_security(scan_report: dict[str, Any]) -> dict[str, Any]:
    findings = scan_report.get("findings", [])

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    secret_count = 0
    dependency_count = 0
    source_code_count = 0

    total_penalty = 0

    for finding in findings:
        severity = str(finding.get("severity", "LOW")).upper()
        category = str(finding.get("category", "")).lower()

        if severity in counts:
            counts[severity] += 1

        total_penalty += SEVERITY_PENALTIES.get(severity, 0)

        if category == "secret":
            secret_count += 1
        elif category == "dependency":
            dependency_count += 1
        elif category == "source code":
            source_code_count += 1

    security_score = max(0, 100 - total_penalty)

    reasons: list[str] = []

    if counts["CRITICAL"] > 0:
        decision = "BLOCK"
        reasons.append("Critical vulnerabilities were detected.")

    elif secret_count > 0:
        decision = "BLOCK"
        reasons.append("Hard-coded secrets or credentials were detected.")

    elif security_score < 60:
        decision = "BLOCK"
        reasons.append("Security score is below 60.")

    elif counts["HIGH"] > 2:
        decision = "REVIEW"
        reasons.append("More than two high-severity issues were detected.")

    elif security_score < 80:
        decision = "REVIEW"
        reasons.append("Security score is between 60 and 79.")

    else:
        decision = "PASS"
        reasons.append("The project satisfies the current security policy.")

    if decision == "PASS":
        review_status = "APPROVED"
        ci_status = "BUILD ALLOWED"
    elif decision == "REVIEW":
        review_status = "MANUAL REVIEW REQUIRED"
        ci_status = "BUILD REQUIRES APPROVAL"
    else:
        review_status = "FAILED"
        ci_status = "BUILD BLOCKED"

    return {
        "security_score": security_score,
        "decision": decision,
        "review_status": review_status,
        "ci_status": ci_status,
        "severity_counts": counts,
        "secret_count": secret_count,
        "dependency_count": dependency_count,
        "source_code_count": source_code_count,
        "total_findings": len(findings),
        "files_scanned": scan_report.get("files_scanned", 0),
        "reasons": reasons,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Secure Code Review Policy Engine"
    )

    parser.add_argument(
        "report",
        nargs="?",
        default="reports/latest_scan.json",
        help="Path to the scanner JSON report",
    )

    parser.add_argument(
        "--output",
        default="reports/policy_result.json",
        help="Path for the policy result",
    )

    arguments = parser.parse_args()

    report_path = Path(arguments.report)

    if not report_path.exists():
        print(f"Report not found: {report_path}")
        raise SystemExit(1)

    try:
        scan_report = json.loads(
            report_path.read_text(encoding="utf-8")
        )
    except json.JSONDecodeError as error:
        print(f"Invalid JSON report: {error}")
        raise SystemExit(1) from error

    result = evaluate_security(scan_report)

    output_path = Path(arguments.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8",
    )

    print(json.dumps(result, indent=2))
    print(f"\nPolicy result saved to: {output_path}")


if __name__ == "__main__":
    main()