import re
from pathlib import Path
from analyzers.rule_engine import run_pattern_scan

RULES = [
    {
        "rule_id": "RUST-001",
        "pattern": re.compile(r"\bunsafe\s*\{"),
        "exclusion": re.compile(r""),
        "severity": "LOW",
        "issue": "Unsafe Block Usage",
        "recommendation": "Ensure unsafe blocks are thoroughly reviewed for memory safety issues.",
        "cwe": "CWE-119"
    },
    {
        "rule_id": "RUST-002",
        "pattern": re.compile(r"\bCommand::new\s*\(\s*[a-zA-Z0-9_]+"),
        "exclusion": re.compile(r"\bCommand::new\s*\(\s*\"[^\"]*\""),
        "severity": "HIGH",
        "issue": "Potential Command Injection",
        "recommendation": "Avoid Command::new() with unvalidated user input. Hardcode the executable and pass arguments safely.",
        "cwe": "CWE-78"
    }
]

def analyze(file_path: Path, target_root: Path) -> list[dict]:
    return run_pattern_scan(file_path, target_root, RULES, "Rust SAST", "Rust")
