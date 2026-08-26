import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "CSS-001",
        "pattern": re.compile(r"url\(\s*['\"]?http:"),
        "exclusion": re.compile(r""),
        "severity": "LOW",
        "issue": "Insecure Resource Loading",
        "recommendation": "Load resources over HTTPS instead of HTTP.",
        "cwe": "CWE-319"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "CSS SAST", "CSS")
