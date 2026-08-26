import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "C-001",
        "pattern": re.compile(r"\bstrcpy\s*\(\s*[^,]+,\s*[^)]+\)"),
        "exclusion": re.compile(r"\bstrcpy\s*\(\s*[^,]+,\s*\"[^\"]*\"\s*\)"),
        "severity": "HIGH",
        "issue": "Potential Buffer Overflow via strcpy",
        "recommendation": "Replace unsafe strcpy() with a bounds-checked alternative like strncpy() or strlcpy() and validate the destination buffer size before copying data.",
        "cwe": "CWE-120"
    },
    {
        "rule_id": "C-002",
        "pattern": re.compile(r"\bsystem\s*\(\s*[^)]+\)"),
        "exclusion": re.compile(r"\bsystem\s*\(\s*\"[^\"]*\"\s*\)"),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid system() where possible. Use a safe API and strictly validate and constrain any required arguments.",
        "cwe": "CWE-78"
    },
    {
        "rule_id": "C-003",
        "pattern": re.compile(r"\bprintf\s*\(\s*[^)]+\)"),
        "exclusion": re.compile(r"\bprintf\s*\(\s*\"[^\"]*\"[^\)]*\)"),
        "severity": "HIGH",
        "issue": "Format String Vulnerability",
        "recommendation": "Never pass user input directly as a format string. Use printf(\"%s\", user_input) instead.",
        "cwe": "CWE-134"
    },
    {
        "rule_id": "C-004",
        "pattern": re.compile(r"\b(malloc|calloc|realloc)\s*\("),
        "exclusion": re.compile(r"sizeof"),
        "severity": "MEDIUM",
        "issue": "Suspicious Memory Allocation",
        "recommendation": "Ensure memory allocations account for correct types and sizes to prevent integer overflows.",
        "cwe": "CWE-131"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "C/C++ SAST", "C/C++")
