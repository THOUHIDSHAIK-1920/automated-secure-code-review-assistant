import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "SQL-001",
        "pattern": re.compile(r"\bEXEC\(\s*@"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Dynamic SQL Execution",
        "recommendation": "Avoid executing dynamic SQL strings containing user variables. Use sp_executesql with parameters.",
        "cwe": "CWE-89"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "SQL SAST", "SQL")
