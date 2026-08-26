import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "GO-001",
        "pattern": re.compile(r"\bexec\.Command\s*\(\s*[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r"\bexec\.Command\s*\(\s*\"[^\"]*\""),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid using user input directly in exec.Command without strict validation.",
        "cwe": "CWE-78"
    },
    {
        "rule_id": "GO-002",
        "pattern": re.compile(r"\bdb\.Query\s*\(\s*fmt\.Sprintf"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Potential SQL Injection",
        "recommendation": "Use parameterized inputs for database queries instead of fmt.Sprintf().",
        "cwe": "CWE-89"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "Go SAST", "Go")
