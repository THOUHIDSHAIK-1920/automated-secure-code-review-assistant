import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "JS-001",
        "pattern": re.compile(r"\.innerHTML\s*=\s*[^;\n]+"),
        "exclusion": re.compile(r"\.innerHTML\s*=\s*(?:\"[^\"]*\"|'[^\']*')"),
        "severity": "HIGH",
        "issue": "DOM-based XSS (innerHTML)",
        "recommendation": "Avoid assigning untrusted input to innerHTML. Use textContent or safely sanitize the content before rendering.",
        "cwe": "CWE-79"
    },
    {
        "rule_id": "JS-002",
        "pattern": re.compile(r"\beval\s*\(\s*[^)]+\)"),
        "exclusion": re.compile(r"\beval\s*\(\s*(?:\"[^\"]*\"|'[^\']*')\s*\)"),
        "severity": "CRITICAL",
        "issue": "Dangerous Function: eval()",
        "recommendation": "Avoid eval() due to arbitrary code execution risk. Parse JSON using JSON.parse() or rewrite logic.",
        "cwe": "CWE-95"
    },
    {
        "rule_id": "JS-003",
        "pattern": re.compile(r"(?:exec|spawn)\s*\(\s*[^)]+\)"),
        "exclusion": re.compile(r"(?:exec|spawn)\s*\(\s*(?:\"[^\"]*\"|'[^\']*')"),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid executing OS commands with untrusted input. Use sanitized arrays and child_process.execFile safer APIs.",
        "cwe": "CWE-78"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "JS/TS SAST", "JavaScript/TypeScript")
