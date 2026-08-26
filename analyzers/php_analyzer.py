import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "PHP-001",
        "pattern": re.compile(r"\beval\s*\(\s*\$[a-zA-Z0-9_]+\s*\)"),
        "exclusion": re.compile(r""),
        "severity": "CRITICAL",
        "issue": "Dangerous Function: eval()",
        "recommendation": "eval() allows arbitrary code execution. Refactor code to avoid evaluating strings dynamically.",
        "cwe": "CWE-95"
    },
    {
        "rule_id": "PHP-002",
        "pattern": re.compile(r"\b(system|exec|shell_exec|passthru)\s*\(\s*\$[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r"escapeshellcmd|escapeshellarg"),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid invoking shell commands with user input. Use escapeshellarg() if strictly necessary.",
        "cwe": "CWE-78"
    },
    {
        "rule_id": "PHP-003",
        "pattern": re.compile(r"\b(include|require|include_once|require_once)\s*\(\s*\$[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r"__DIR__|__FILE__"),
        "severity": "HIGH",
        "issue": "Potential Local File Inclusion (LFI)",
        "recommendation": "Do not include files directly from user input. Map inputs to safe filenames or use absolute paths.",
        "cwe": "CWE-98"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "PHP SAST", "PHP")
