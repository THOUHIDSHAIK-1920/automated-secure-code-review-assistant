import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "KOTLIN-001",
        "pattern": re.compile(r"\bRuntime\.getRuntime\(\)\.exec\("),
        "exclusion": re.compile(r""),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid using Runtime.exec(). Use ProcessBuilder safely.",
        "cwe": "CWE-78"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "Kotlin SAST", "Kotlin")
