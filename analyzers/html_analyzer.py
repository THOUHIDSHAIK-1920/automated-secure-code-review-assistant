import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "HTML-001",
        "pattern": re.compile(r"<script.*?>.*?(innerHtml|document\.write|eval).*?</script>", re.IGNORECASE),
        "exclusion": re.compile(r""),
        "severity": "MEDIUM",
        "issue": "Potential XSS in inline script",
        "recommendation": "Avoid using inline script with dangerous DOM manipulation functions.",
        "cwe": "CWE-79"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "HTML SAST", "HTML")
