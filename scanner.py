from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SKIP_FOLDERS = {
    ".venv",
    "venv",
    "env",
    ".git",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    "temp_scans",
}


SECRET_RULES = [
    {
        "rule_id": "SECRET001",
        "pattern": re.compile(
            r"""(?ix)
            \b(password|passwd|pwd)\b
            \s*=\s*
            ["'][^"'\n]{4,}["']
            """
        ),
        "issue": "Possible hard-coded password",
        "recommendation": (
            "Remove the password from source code and load it from an "
            "environment variable or secret-management service."
        ),
    },
    {
        "rule_id": "SECRET002",
        "pattern": re.compile(
            r"""(?ix)
            \b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b
            \s*=\s*
            ["'][^"'\n]{8,}["']
            """
        ),
        "issue": "Possible hard-coded API key or access token",
        "recommendation": (
            "Store the key in an environment variable or secure secret store."
        ),
    },
    {
        "rule_id": "SECRET003",
        "pattern": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "issue": "Possible AWS access key",
        "recommendation": (
            "Revoke the exposed key immediately and replace it with a secret "
            "loaded securely at runtime."
        ),
    },
    {
        "rule_id": "SECRET004",
        "pattern": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "issue": "Possible GitHub access token",
        "recommendation": (
            "Revoke the token and store the replacement in GitHub Secrets or "
            "another secure secret store."
        ),
    },
]


BANDIT_RECOMMENDATIONS = {
    "B105": "Remove the hard-coded password and use an environment variable.",
    "B106": "Do not pass hard-coded passwords to functions.",
    "B107": "Remove the hard-coded password from the function default value.",
    "B301": (
        "Avoid loading untrusted pickle data. Use a safer format such as JSON."
    ),
    "B307": (
        "Avoid eval(). Use explicit parsing or a restricted safe operation."
    ),
    "B324": (
        "Use a modern secure hash such as SHA-256 or SHA-3 where appropriate."
    ),
    "B501": (
        "Enable TLS certificate verification for HTTPS requests."
    ),
    "B602": (
        "Avoid shell=True. Pass command arguments as a list and validate input."
    ),
    "B608": (
        "Use parameterised SQL queries instead of building SQL with strings."
    ),
}


def find_cli(name: str) -> str | None:
    """Find an installed command inside or outside the virtual environment."""

    located = shutil.which(name)
    if located:
        return located

    executable_folder = Path(sys.executable).parent

    candidates = [
        executable_folder / f"{name}.exe",
        executable_folder / name,
    ]

    for candidate in candidates:
        if candidate.exists():
            return str(candidate)

    return None


def safe_relative(file_path: Path, root: Path) -> str:
    """Return a readable path relative to the project."""

    try:
        base = root if root.is_dir() else root.parent
        return str(file_path.resolve().relative_to(base.resolve()))
    except ValueError:
        return str(file_path)


def python_files(target: Path) -> list[Path]:
    """Collect Python files while skipping virtual environments and builds."""

    if target.is_file():
        return [target] if target.suffix.lower() == ".py" else []

    files: list[Path] = []

    for file_path in target.rglob("*.py"):
        if any(folder in SKIP_FOLDERS for folder in file_path.parts):
            continue
        files.append(file_path)

    return files


def bandit_recommendation(rule_id: str) -> str:
    return BANDIT_RECOMMENDATIONS.get(
        rule_id,
        "Review the flagged code and replace it with a safer implementation.",
    )


def run_bandit_scan(target: Path) -> tuple[list[dict[str, Any]], str | None]:
    """Run Bandit and convert its output into dashboard findings."""

    bandit = find_cli("bandit")

    if not bandit:
        return [], "Bandit is not installed or could not be found."

    if target.is_dir():
        command = [
            bandit,
            "-r",
            str(target),
            "-f",
            "json",
            "-q",
            "-x",
            ",".join(SKIP_FOLDERS),
        ]
    else:
        command = [
            bandit,
            str(target),
            "-f",
            "json",
            "-q",
        ]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "Bandit scan timed out."
    except OSError as error:
        return [], f"Bandit could not run: {error}"

    output = completed.stdout.strip()

    if not output:
        if completed.returncode == 0:
            return [], None

        return [], completed.stderr.strip() or "Bandit produced no report."

    try:
        report = json.loads(output)
    except json.JSONDecodeError:
        return [], "Bandit returned an invalid JSON report."

    findings: list[dict[str, Any]] = []

    for issue in report.get("results", []):
        rule_id = str(issue.get("test_id", "BANDIT"))
        filename = Path(str(issue.get("filename", "")))

        findings.append(
            {
                "category": "Source Code",
                "severity": str(
                    issue.get("issue_severity", "MEDIUM")
                ).upper(),
                "confidence": str(
                    issue.get("issue_confidence", "MEDIUM")
                ).upper(),
                "file": safe_relative(filename, target),
                "line": int(issue.get("line_number", 0) or 0),
                "rule_id": rule_id,
                "issue": str(
                    issue.get("issue_text", "Potential security issue")
                ),
                "recommendation": bandit_recommendation(rule_id),
                "code": str(issue.get("code", "")).strip(),
                "tool": "Bandit",
            }
        )

    return findings, None


def locate_requirements(target: Path) -> Path | None:
    """Locate requirements.txt in the selected project."""

    if target.is_file() and target.name.lower() == "requirements.txt":
        return target

    base = target if target.is_dir() else target.parent
    requirements = base / "requirements.txt"

    return requirements if requirements.exists() else None


def run_dependency_scan(
    target: Path,
) -> tuple[list[dict[str, Any]], str | None]:
    """Run pip-audit against requirements.txt."""

    requirements = locate_requirements(target)

    if not requirements:
        return [], "No requirements.txt file was found."

    pip_audit = find_cli("pip-audit")

    if not pip_audit:
        return [], "pip-audit is not installed or could not be found."

    command = [
        pip_audit,
        "-r",
        str(requirements),
        "-f",
        "json",
    ]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "Dependency scan timed out."
    except OSError as error:
        return [], f"pip-audit could not run: {error}"

    output = completed.stdout.strip()

    if not output:
        if completed.returncode == 0:
            return [], None

        return [], completed.stderr.strip() or "pip-audit produced no report."

    try:
        report = json.loads(output)
    except json.JSONDecodeError:
        return [], "pip-audit returned an invalid JSON report."

    if isinstance(report, dict):
        dependencies = report.get("dependencies", [])
    elif isinstance(report, list):
        dependencies = report
    else:
        dependencies = []

    findings: list[dict[str, Any]] = []

    for dependency in dependencies:
        package_name = str(dependency.get("name", "Unknown package"))
        installed_version = str(dependency.get("version", "Unknown"))

        for vulnerability in dependency.get("vulns", []):
            vulnerability_id = str(
                vulnerability.get("id", "DEPENDENCY")
            )

            fixed_versions = [
                str(version)
                for version in vulnerability.get("fix_versions", [])
            ]

            if fixed_versions:
                recommendation = (
                    f"Upgrade {package_name} to version "
                    f"{', '.join(fixed_versions)} or later."
                )
            else:
                recommendation = (
                    f"Review or replace {package_name}. "
                    "No fixed version was listed in the audit report."
                )

            findings.append(
                {
                    "category": "Dependency",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "file": safe_relative(requirements, target),
                    "line": 0,
                    "rule_id": vulnerability_id,
                    "issue": (
                        f"Known vulnerability in {package_name} "
                        f"{installed_version}"
                    ),
                    "recommendation": recommendation,
                    "code": (
                        f"{package_name}=={installed_version}"
                    ),
                    "tool": "pip-audit",
                }
            )

    return findings, None


def run_secret_scan(
    target: Path,
) -> tuple[list[dict[str, Any]], str | None]:
    """Search source files for common hard-coded secret patterns."""

    findings: list[dict[str, Any]] = []
    files = python_files(target)

    for file_path in files:
        try:
            contents = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except OSError:
            continue

        for line_number, line in enumerate(contents.splitlines(), start=1):
            for rule in SECRET_RULES:
                if rule["pattern"].search(line):
                    findings.append(
                        {
                            "category": "Secret",
                            "severity": "CRITICAL",
                            "confidence": "MEDIUM",
                            "file": safe_relative(file_path, target),
                            "line": line_number,
                            "rule_id": rule["rule_id"],
                            "issue": rule["issue"],
                            "recommendation": rule["recommendation"],
                            "code": line.strip(),
                            "tool": "Secret Scanner",
                        }
                    )

    return findings, None


def scan_project(target_path: str | Path) -> dict[str, Any]:
    """Run every supported security scan against a file or project."""

    target = Path(target_path).resolve()

    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    bandit_findings, bandit_error = run_bandit_scan(target)
    dependency_findings, dependency_error = run_dependency_scan(target)
    secret_findings, secret_error = run_secret_scan(target)

    try:
        from analyzers import run_language_analyzers, get_language_from_filename
        multi_lang_findings = run_language_analyzers(target)
        
        if target.is_file():
            total_files = 1 if get_language_from_filename(target.name) else 0
        else:
            total_files = len([f for f in target.rglob("*") if f.is_file() and get_language_from_filename(f.name)])
    except ImportError:
        multi_lang_findings = []
        total_files = len(python_files(target))

    findings = (
        bandit_findings
        + dependency_findings
        + secret_findings
        + multi_lang_findings
    )

    findings.sort(
        key=lambda finding: (
            {
                "CRITICAL": 0,
                "HIGH": 1,
                "MEDIUM": 2,
                "LOW": 3,
            }.get(finding["severity"], 4),
            finding["file"],
            finding["line"],
        )
    )

    return {
        "target": str(target),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "files_scanned": total_files,
        "total_findings": len(findings),
        "findings": findings,
        "tool_status": {
            "bandit": {
                "success": bandit_error is None,
                "error": bandit_error,
            },
            "dependency_scan": {
                "success": dependency_error is None,
                "error": dependency_error,
            },
            "secret_scan": {
                "success": secret_error is None,
                "error": secret_error,
            },
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Automated Secure Code Review Scanner"
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Python file or project directory to scan",
    )
    parser.add_argument(
        "--output",
        default="reports/latest_scan.json",
        help="JSON report output path",
    )

    arguments = parser.parse_args()

    try:
        report = scan_project(arguments.target)
    except (FileNotFoundError, ValueError) as error:
        print(f"Scan failed: {error}")
        raise SystemExit(1) from error

    output_path = Path(arguments.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2))
    print(f"\nReport saved to: {output_path}")


if __name__ == "__main__":
  
    main()