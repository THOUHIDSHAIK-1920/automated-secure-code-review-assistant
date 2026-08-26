# Automated Secure Code Review Assistant (SecureCode)

SecureCode is an automated security scanning and analysis assistant supporting multi-language projects. 

## Features
- **UI & Dashboard**: Built on Streamlit, providing manual code review and complete ZIP project scanning capabilities.
- **Language Detection & Routing**: Automatically routes source code to the relevant language analyzer.
- **Existing Python Analyzer**: Retains full support for the original Python analyzer using Bandit, pip-audit, and standard secret scanning.
- **Multi-Language SAST Analysis**: Supports 16 additional languages/extensions with native rules-based static application security testing (SAST). 

## Supported Languages
- Python (`.py`)
- C/C++ (`.c`, `.cpp`, `.cc`, `.cxx`)
- Java (`.java`)
- JavaScript/TypeScript (`.js`, `.ts`)
- C# (`.cs`)
- PHP (`.php`)
- Go (`.go`)
- Rust (`.rs`)
- Kotlin (`.kt`)
- Swift (`.swift`)
- HTML (`.html`)
- CSS (`.css`)
- SQL (`.sql`)

## SAST Architecture
The system performs static analysis using language-specific security rules and SAST techniques to identify common vulnerability patterns. 
- Validation layers prevent dangerous file uploads and size limits without executing source code.
- Files are parsed and evaluated against modular components in `analyzers/` which run pattern-matching for well-known dangerous behaviors (Command Injection, DOM XSS, LFI).
- Findings are normalized into a single readable dashboard view. 

### Security Limitations
While SecureCode statically evaluates token usage, its engine is rule-based and not a substitute for formal logic or data-flow verification. Occasional false positives (marked under Medium or Low severity issues) might arise without full AST resolution on un-supported runtimes. SecureCode does not use any non-local dependencies or external AI capabilities for static pattern generation.

## Categories & Severities
Issues fall into Source Code, Dependency, and Secret tracking. Severities (CRITICAL, HIGH, MEDIUM, LOW) impact the global **Security Score (0–100 scale)**:
- **BLOCK**: Imposed if the codebase contains CRITICAL vulnerabilities, detected secrets, or scores below 60.
- **REVIEW**: Triggered by multiple HIGH variants or scores below 80.
- **ALLOW**: Achieved for a successful scan with minimal detected issues.

## Testing Usage
You can run locally with `streamlit run app.py` and upload files from the `tests/` directory to evaluate the platform.
