import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "CS-001",
        "pattern": re.compile(r"\bProcess\.Start\s*\(\s*[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r"\bProcess\.Start\s*\(\s*\"[^\"]*\"\s*\)"),
        "severity": "CRITICAL",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid Process.Start() with untrusted input. Use System.Diagnostics.Process securely by strictly parsing arguments.",
        "cwe": "CWE-78"
    },
    {
        "rule_id": "CS-002",
        "pattern": re.compile(r"\bSqlCommand\s*\(\s*[a-zA-Z0-9_]+\s*\+\s*[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Potential SQL Injection",
        "recommendation": "Use parameterized queries (e.g., cmd.Parameters.AddWithValue) instead of concatenating strings.",
        "cwe": "CWE-89"
    },
    {
        "rule_id": "CS-003",
        "pattern": re.compile(r"\bBinaryFormatter\b"),
        "exclusion": re.compile(r""),
        "severity": "HIGH",
        "issue": "Unsafe Deserialization",
        "recommendation": "BinaryFormatter is insecure and deprecated. Use JsonSerializer or DataContractSerializer.",
        "cwe": "CWE-502"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "C# SAST", "C#")
