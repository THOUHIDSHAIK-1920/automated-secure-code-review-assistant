import re
from pathlib import Path
from typing import Any

def safe_relative(file_path: Path, root: Path) -> str:
    try:
        base = root if root.is_dir() else root.parent
        return str(file_path.resolve().relative_to(base.resolve()))
    except ValueError:
        return str(file_path)

def run_pattern_scan(file_path: Path, target_root: Path, rules: list, tool_name: str, language_name: str) -> list[dict[str, Any]]:
    findings = []
    try:
        contents = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for line_number, line in enumerate(contents.splitlines(), start=1):
        for rule in rules:
            if rule["pattern"].search(line):
                if "exclusion" in rule and rule["exclusion"].search(line):
                    continue
                
                findings.append({
                    "category": rule.get("category", "Source Code"),
                    "severity": rule["severity"],
                    "confidence": "MEDIUM",
                    "file": safe_relative(file_path, target_root),
                    "line": line_number,
                    "rule_id": rule.get("rule_id", "SAST-001"),
                    "issue": rule["issue"],
                    "recommendation": rule["recommendation"],
                    "code": line.strip()[:100], 
                    "tool": tool_name,
                    "cwe": rule.get("cwe", "CWE-unspecified"),
                    "language": language_name
                })
    return findings
