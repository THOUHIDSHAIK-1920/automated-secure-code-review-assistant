import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "SWIFT-001",
        "pattern": re.compile(r"\bProcess\(\)"),
        "exclusion": re.compile(r""),
        "severity": "MEDIUM",
        "issue": "Potential Command Execution",
        "recommendation": "Ensure Process() receives safe, hardcoded executables.",
        "cwe": "CWE-78"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "Swift SAST", "Swift")
