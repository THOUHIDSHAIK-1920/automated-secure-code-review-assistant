from pathlib import Path
from typing import Any

from .c_cpp_analyzer import analyze as analyze_c_cpp
from .java_analyzer import analyze as analyze_java
from .javascript_analyzer import analyze as analyze_javascript
from .csharp_analyzer import analyze as analyze_csharp
from .php_analyzer import analyze as analyze_php
from .go_analyzer import analyze as analyze_go
from .rust_analyzer import analyze as analyze_rust
from .kotlin_analyzer import analyze as analyze_kotlin
from .swift_analyzer import analyze as analyze_swift
from .html_analyzer import analyze as analyze_html
from .css_analyzer import analyze as analyze_css
from .sql_analyzer import analyze as analyze_sql

def get_language_from_filename(filename: str) -> str | None:
    ext = Path(filename).suffix.lower()
    mapping = {
        ".c": "c_cpp",
        ".cpp": "c_cpp",
        ".cc": "c_cpp",
        ".cxx": "c_cpp",
        ".java": "java",
        ".js": "javascript",
        ".ts": "javascript",
        ".cs": "csharp",
        ".php": "php",
        ".go": "go",
        ".rs": "rust",
        ".kt": "kotlin",
        ".swift": "swift",
        ".html": "html",
        ".css": "css",
        ".sql": "sql",
        ".py": "python"
    }
    return mapping.get(ext)


def get_display_language_and_engine(filename: str) -> tuple[str, str]:
    ext = Path(filename).suffix.lower()
    if ext == ".py":
        return "Python", "Existing Python Analyzer"
    elif ext in {".c", ".cpp", ".cc", ".cxx"}:
        return "C/C++", "C/C++ SAST"
    elif ext == ".java":
        return "Java", "Java SAST"
    elif ext in {".js", ".ts"}:
        return "JavaScript/TypeScript", "JS/TS SAST"
    elif ext == ".cs":
        return "C#", "C# SAST"
    elif ext == ".php":
        return "PHP", "PHP SAST"
    elif ext == ".go":
        return "Go", "Go SAST"
    elif ext == ".rs":
        return "Rust", "Rust SAST"
    elif ext == ".kt":
        return "Kotlin", "Kotlin SAST"
    elif ext == ".swift":
        return "Swift", "Swift SAST"
    elif ext == ".html":
        return "HTML", "HTML SAST"
    elif ext == ".css":
        return "CSS", "CSS SAST"
    elif ext == ".sql":
        return "SQL", "SQL SAST"
    
    return "Unknown", "None"

def run_language_analyzers(target_root: Path) -> list[dict[str, Any]]:
    findings = []
    analyzers = {
        "c_cpp": analyze_c_cpp,
        "java": analyze_java,
        "javascript": analyze_javascript,
        "csharp": analyze_csharp,
        "php": analyze_php,
        "go": analyze_go,
        "rust": analyze_rust,
        "kotlin": analyze_kotlin,
        "swift": analyze_swift,
        "html": analyze_html,
        "css": analyze_css,
        "sql": analyze_sql
    }

    # Find all files recursively in the target completely
    if target_root.is_file():
        files = [target_root]
    else:
        files = [f for f in target_root.rglob("*") if f.is_file()]

    for file_path in files:
        lang = get_language_from_filename(file_path.name)
        if not lang or lang not in analyzers:
            continue
        
        try:
            finding_list = analyzers[lang](file_path, target_root)
            findings.extend(finding_list)
        except Exception as e:
            print(f"Error analyzing {file_path} for {lang}: {e}")
            pass
            
    return findings
