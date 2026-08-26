import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "JAVA-001",
        "pattern": re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\(\s*[^)]+\)"),
        "exclusion": re.compile(r"\bexec\s*\(\s*\"[^\"]*\"\s*\)"),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid using Runtime.exec() with untrusted input. Use ProcessBuilder and strictly control arguments.",
        "cwe": "CWE-78"
    },
    {
        "rule_id": "JAVA-002",
        "pattern": re.compile(r"\b(?:execute\!|executeQuery|executeUpdate|execute)\s*\(.*?\+.*\)"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Potential SQL Injection",
        "recommendation": "Use PreparedStatement with parameterized queries instead of constructing SQL statements through string concatenation.",
        "cwe": "CWE-89"
    },
    {
        "rule_id": "JAVA-003",
        "pattern": re.compile(r"\bMessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-1)\""),
        "exclusion": re.compile(r""),
        "severity": "MEDIUM",
        "issue": "Weak Cryptographic Hashing",
        "recommendation": "Replace weak algorithms (MD5, SHA-1) with stronger alternatives like SHA-256 or SHA-3.",
        "cwe": "CWE-328"
    },
    {
        "rule_id": "JAVA-004",
        "pattern": re.compile(r"\bObjectInputStream\b"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Unsafe Deserialization",
        "recommendation": "Avoid deserializing untrusted data. Use safer formats like JSON or robustly validate classes during deserialization.",
        "cwe": "CWE-502"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "Java SAST", "Java")
