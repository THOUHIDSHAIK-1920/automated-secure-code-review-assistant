from __future__ import annotations

import json
import shutil
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

from policy_engine import evaluate_security
from report_utils import (
    create_summary_report,
    export_all_reports,
    findings_to_dataframe,
)
from scanner import scan_project


REPORTS_DIR = Path("reports")
TEMP_DIR = Path("temp_scans")

REPORTS_DIR.mkdir(exist_ok=True)
TEMP_DIR.mkdir(exist_ok=True)


st.set_page_config(
    page_title="SecureCode Guardian",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


st.markdown(
    """
    <style>
    .stApp {
        background-color: #f4f7fb;
        color: #10213b;
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0b1730 0%, #10264a 100%);
    }

    [data-testid="stSidebar"] * {
        color: white;
    }

    .brand-title {
        font-size: 27px;
        font-weight: 800;
        margin-bottom: 4px;
    }

    .brand-subtitle {
        color: #b9c7dc;
        font-size: 13px;
        margin-bottom: 25px;
    }

    .hero {
        padding: 26px 30px;
        border-radius: 20px;
        background: linear-gradient(135deg, #10264a, #1769aa);
        color: white;
        margin-bottom: 22px;
    }

    .hero h1 {
        margin: 0;
        font-size: 34px;
    }

    .hero p {
        margin-top: 10px;
        color: #dbeafe;
        max-width: 850px;
    }

    .metric-card {
        background: white;
        border: 1px solid #dfe7f1;
        border-radius: 17px;
        padding: 18px;
        min-height: 120px;
        box-shadow: 0 8px 24px rgba(15, 35, 70, 0.06);
    }

    .metric-label {
        color: #66758a;
        font-size: 13px;
        margin-bottom: 9px;
    }

    .metric-value {
        color: #10213b;
        font-size: 28px;
        font-weight: 800;
    }

    .decision-pass {
        background: #dcfce7;
        color: #166534;
        border: 1px solid #86efac;
        border-radius: 14px;
        padding: 18px;
        font-size: 24px;
        font-weight: 800;
        text-align: center;
    }

    .decision-review {
        background: #ffedd5;
        color: #9a3412;
        border: 1px solid #fdba74;
        border-radius: 14px;
        padding: 18px;
        font-size: 24px;
        font-weight: 800;
        text-align: center;
    }

    .decision-block {
        background: #fee2e2;
        color: #991b1b;
        border: 1px solid #fca5a5;
        border-radius: 14px;
        padding: 18px;
        font-size: 24px;
        font-weight: 800;
        text-align: center;
    }

    .info-box {
        background: white;
        border: 1px solid #dfe7f1;
        border-radius: 16px;
        padding: 18px;
        margin-bottom: 15px;
    }

    .workflow-step {
        background: white;
        border-left: 5px solid #2563eb;
        border-radius: 12px;
        padding: 15px;
        margin-bottom: 11px;
    }

    input, textarea {
        color: #10213b !important;
    }

    .stButton > button,
    .stDownloadButton > button {
        border-radius: 10px;
        font-weight: 700;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def initialize_state() -> None:
    if "scan_report" not in st.session_state:
        st.session_state.scan_report = None

    if "policy_result" not in st.session_state:
        st.session_state.policy_result = None

    if "report_paths" not in st.session_state:
        st.session_state.report_paths = {}


def load_previous_report() -> None:
    scan_path = REPORTS_DIR / "latest_scan.json"
    policy_path = REPORTS_DIR / "policy_result.json"

    if (
        st.session_state.scan_report is None
        and scan_path.exists()
        and policy_path.exists()
    ):
        try:
            st.session_state.scan_report = json.loads(
                scan_path.read_text(encoding="utf-8")
            )

            st.session_state.policy_result = json.loads(
                policy_path.read_text(encoding="utf-8")
            )
        except json.JSONDecodeError:
            pass


def metric_card(
    label: str,
    value: str | int,
    colour: str = "#10213b",
) -> None:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value" style="color:{colour};">
                {value}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def save_uploaded_file(
    uploaded_file: Any,
    destination: Path,
) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(uploaded_file.getvalue())
    return destination


def safely_extract_zip(
    zip_path: Path,
    destination: Path,
) -> Path:
    if destination.exists():
        shutil.rmtree(destination)

    destination.mkdir(parents=True, exist_ok=True)
    destination_root = destination.resolve()

    with zipfile.ZipFile(zip_path, "r") as archive:
        for member in archive.infolist():
            member_path = (destination / member.filename).resolve()

            if not str(member_path).startswith(str(destination_root)):
                raise ValueError(
                    "The ZIP contains an unsafe file path."
                )

        archive.extractall(destination)

    return destination


def run_scan(target: Path) -> None:
    with st.spinner(
        "Scanning source code, dependencies and secrets..."
    ):
        scan_report = scan_project(target)
        policy_result = evaluate_security(scan_report)

        report_paths = export_all_reports(
            scan_report,
            policy_result,
            REPORTS_DIR,
        )

    st.session_state.scan_report = scan_report
    st.session_state.policy_result = policy_result
    st.session_state.report_paths = report_paths

    st.success("Security review completed successfully.")


def decision_card(decision: str) -> None:
    decision = decision.upper()

    if decision == "PASS":
        css_class = "decision-pass"
        icon = "✅"
    elif decision == "REVIEW":
        css_class = "decision-review"
        icon = "⚠️"
    else:
        css_class = "decision-block"
        icon = "⛔"

    st.markdown(
        f"""
        <div class="{css_class}">
            {icon} {decision}
        </div>
        """,
        unsafe_allow_html=True,
    )


def show_no_report_message() -> None:
    st.info(
        "No security scan is available yet. Use Manual Code Review "
        "or Project Scan to analyse source code."
    )


def severity_chart(policy_result: dict[str, Any]) -> None:
    counts = policy_result.get("severity_counts", {})

    chart_data = pd.DataFrame(
        {
            "Severity": [
                "Critical",
                "High",
                "Medium",
                "Low",
            ],
            "Count": [
                counts.get("CRITICAL", 0),
                counts.get("HIGH", 0),
                counts.get("MEDIUM", 0),
                counts.get("LOW", 0),
            ],
        }
    )

    figure = px.bar(
        chart_data,
        x="Severity",
        y="Count",
        text="Count",
        title="Vulnerability Severity Distribution",
    )

    figure.update_layout(
        showlegend=False,
        height=380,
        margin=dict(l=20, r=20, t=55, b=20),
    )

    st.plotly_chart(
        figure,
        use_container_width=True,
    )


def category_chart(scan_report: dict[str, Any]) -> None:
    findings = findings_to_dataframe(scan_report)

    if findings.empty:
        st.success("No security findings were detected.")
        return

    category_counts = (
        findings["category"]
        .value_counts()
        .rename_axis("Category")
        .reset_index(name="Count")
    )

    figure = px.pie(
        category_counts,
        names="Category",
        values="Count",
        hole=0.55,
        title="Findings by Security Category",
    )

    figure.update_layout(
        height=380,
        margin=dict(l=20, r=20, t=55, b=20),
    )

    st.plotly_chart(
        figure,
        use_container_width=True,
    )


initialize_state()
load_previous_report()


with st.sidebar:
    st.markdown(
        '<div class="brand-title">🛡️ SecureCode</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="brand-subtitle">
            Automated Secure Code Review Assistant
        </div>
        """,
        unsafe_allow_html=True,
    )

    page = st.radio(
        "Navigation",
        [
            "Security Overview",
            "Manual Code Review",
            "Project ZIP Scan",
            "Vulnerability Details",
            "CI/CD Security Gate",
            "Reports",
        ],
        label_visibility="collapsed",
    )

    st.divider()

    if st.session_state.policy_result:
        result = st.session_state.policy_result

        st.caption("Latest Review")

        st.metric(
            "Security Score",
            f"{result.get('security_score', 100)}/100",
        )

        st.write(
            f"Decision: **{result.get('decision', 'PASS')}**"
        )
    else:
        st.caption("No project has been scanned yet.")

    st.divider()
    st.caption("IDE + CI security review demonstration")


if page == "Security Overview":
    st.markdown(
        """
        <div class="hero">
            <h1>Automated Secure Code Review Assistant</h1>
            <p>
                Analyse source code, identify vulnerabilities,
                detect exposed secrets, inspect dependencies and
                automatically decide whether a CI/CD build should
                be allowed, reviewed or blocked.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not st.session_state.scan_report:
        st.subheader("How the Project Works")

        workflow = [
            (
                "1. Developer Input",
                "The user uploads a source-code file, pastes source code "
                "or submits a complete project ZIP.",
            ),
            (
                "2. Automated Security Scan",
                "Bandit scans Python code, pip-audit checks "
                "dependencies and the secret scanner detects exposed "
                "passwords, tokens and API keys.",
            ),
            (
                "3. Security Policy Evaluation",
                "The policy engine calculates a security score and "
                "applies PASS, REVIEW or BLOCK rules.",
            ),
            (
                "4. Dashboard and CI Decision",
                "The dashboard displays findings, remediation steps, "
                "charts and downloadable reports.",
            ),
        ]

        for title, description in workflow:
            st.markdown(
                f"""
                <div class="workflow-step">
                    <strong>{title}</strong><br>
                    {description}
                </div>
                """,
                unsafe_allow_html=True,
            )

    else:
        scan_report = st.session_state.scan_report
        policy_result = st.session_state.policy_result
        counts = policy_result.get("severity_counts", {})

        columns = st.columns(6)

        cards = [
            (
                "Security Score",
                f"{policy_result.get('security_score', 100)}/100",
                "#2563eb",
            ),
            (
                "Files Scanned",
                scan_report.get("files_scanned", 0),
                "#0891b2",
            ),
            (
                "Critical Issues",
                counts.get("CRITICAL", 0),
                "#dc2626",
            ),
            (
                "High Issues",
                counts.get("HIGH", 0),
                "#ea580c",
            ),
            (
                "Secrets",
                policy_result.get("secret_count", 0),
                "#be123c",
            ),
            (
                "Dependencies",
                policy_result.get("dependency_count", 0),
                "#7c3aed",
            ),
        ]

        for column, card in zip(columns, cards):
            with column:
                metric_card(*card)

        st.write("")
        left, right = st.columns([1, 2])

        with left:
            st.subheader("Deployment Decision")
            decision_card(
                policy_result.get("decision", "PASS")
            )

            st.write("")
            st.write(
                f"**Review Status:** "
                f"{policy_result.get('review_status', 'APPROVED')}"
            )

            st.write(
                f"**CI Status:** "
                f"{policy_result.get('ci_status', 'BUILD ALLOWED')}"
            )

            st.write("**Reason:**")

            for reason in policy_result.get("reasons", []):
                st.write(f"• {reason}")

        with right:
            severity_chart(policy_result)

        chart_left, chart_right = st.columns(2)

        with chart_left:
            category_chart(scan_report)

        with chart_right:
            st.subheader("Security Tool Status")

            status_rows = []

            for tool_name, status in scan_report.get(
                "tool_status",
                {},
            ).items():
                status_rows.append(
                    {
                        "Tool": tool_name.replace(
                            "_",
                            " ",
                        ).title(),
                        "Status": (
                            "Completed"
                            if status.get("success")
                            else "Warning"
                        ),
                        "Message": (
                            "Scan completed"
                            if status.get("success")
                            else status.get("error")
                        ),
                    }
                )

            st.dataframe(
                pd.DataFrame(status_rows),
                use_container_width=True,
                hide_index=True,
            )


elif page == "Manual Code Review":
    st.title("Manual Code Review")

    st.write(
        "Paste source code or upload one programming file. "
        "The system will scan it and generate remediation advice."
    )

    uploaded_source = st.file_uploader(
        "Upload a source-code file",
        type=[
            "py", "c", "cpp", "cc", "cxx", "java", "js", 
            "ts", "cs", "php", "go", "rs", "kt", "swift", 
            "html", "css", "sql"
        ],
        accept_multiple_files=False,
        key="manual_source_file",
    )

    pasted_code = st.text_area(
        "Or paste source code",
        height=320,
        placeholder="Paste your source code here...",
    )
        

    if st.button(
        "Run Secure Code Review",
        type="primary",
        use_container_width=True,
    ):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        try:
            if uploaded_source:
                if uploaded_source.size == 0:
                    st.error("Uploaded file is empty.")
                    st.stop()
                if uploaded_source.size > 10 * 1024 * 1024:
                    st.error("Uploaded file is too large. Max allowed is 10 MB.")
                    st.stop()

                if ".." in uploaded_source.name or "/" in uploaded_source.name or "\\" in uploaded_source.name:
                    st.error("Invalid filename.")
                    st.stop()

                ext = Path(uploaded_source.name).suffix.lower()
                supported_exts = {
                    ".py", ".c", ".cpp", ".cc", ".cxx", ".java", 
                    ".js", ".ts", ".cs", ".php", ".go", ".rs", 
                    ".kt", ".swift", ".html", ".css", ".sql"
                }

                if ext not in supported_exts:
                    st.error(f"Unsupported file extension: {ext}")
                    st.stop()
                    
                target = save_uploaded_file(
                    uploaded_source,
                    TEMP_DIR
                    / f"{timestamp}_{uploaded_source.name}",
                )

            elif pasted_code.strip():
                target = TEMP_DIR / f"manual_review_{timestamp}.py"
                target.write_text(
                    pasted_code,
                    encoding="utf-8",
                )

            else:
                st.warning(
                    "Upload a source code file or paste source code."
                )
                st.stop()

            run_scan(target)

        except Exception as error:
            st.error(f"Security scan failed: {error}")

    if st.session_state.scan_report:
        findings = findings_to_dataframe(
            st.session_state.scan_report
        )
        
        try:
            from analyzers import get_display_language_and_engine
            target_file = st.session_state.scan_report.get("target", ".py")
            lang, engine = get_display_language_and_engine(target_file)
            st.write(f"**Language:** {lang} | **Analysis Engine:** {engine}")
        except Exception:
            pass

        st.subheader("Latest Findings")

        if findings.empty:
            st.success(
                "No vulnerabilities were detected in the submitted code."
            )
        else:
            st.dataframe(
                findings,
                use_container_width=True,
                hide_index=True,
            )


elif page == "Project ZIP Scan":
    st.title("Complete Project Scan")

    zip_tab, folder_tab = st.tabs(
        [
            "Upload Project ZIP",
            "Choose Local Project Folder",
        ]
    )

    with zip_tab:
        uploaded_zip = st.file_uploader(
            "Upload one project ZIP file",
            type=["zip"],
            accept_multiple_files=False,
            key="project_zip",
        )

        if st.button(
            "Scan Uploaded ZIP",
            type="primary",
            use_container_width=True,
        ):
            if uploaded_zip is None:
                st.warning("Upload one ZIP file first.")
            else:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

                zip_path = TEMP_DIR / (
                    f"{timestamp}_{uploaded_zip.name}"
                )

                extraction_path = TEMP_DIR / (
                    f"extracted_zip_{timestamp}"
                )

                try:
                    save_uploaded_file(uploaded_zip, zip_path)

                    target = safely_extract_zip(
                        zip_path,
                        extraction_path,
                    )

                    run_scan(target)

                except Exception as error:
                    st.error(f"Project scan failed: {error}")

        with folder_tab:
            st.write(
                "Select your project folder. Only useful source and "
                "configuration files will be uploaded."
            )

            with st.form(
                "folder_scan_form",
                clear_on_submit=False,
            ):
                uploaded_folder = st.file_uploader(
                    "Choose local project folder",
                    type=[
                        "py", "c", "cpp", "cc", "cxx", "java", "js", 
                        "ts", "cs", "php", "go", "rs", "kt", "swift", 
                        "html", "css", "sql", "txt", "toml", "json", 
                        "yaml", "yml", "cfg", "ini", "md", "csv"
                    ],
                    accept_multiple_files="directory",
                    key="project_directory_v2",
                )

                scan_folder = st.form_submit_button(
                    "Scan Selected Folder",
                    type="primary",
                    use_container_width=True,
                )

            if uploaded_folder:
                st.success(
                    f"{len(uploaded_folder)} project files selected."
                )

            if scan_folder:
                if not uploaded_folder:
                    st.warning("Choose a project folder first.")

                else:
                    timestamp = datetime.now().strftime(
                        "%Y%m%d_%H%M%S"
                    )

                    project_path = (
                        TEMP_DIR / f"folder_scan_{timestamp}"
                    )

                    if project_path.exists():
                        shutil.rmtree(project_path)

                    project_path.mkdir(
                        parents=True,
                        exist_ok=True,
                    )

                    project_root = project_path.resolve()

                    skipped_folders = {
                        ".git",
                        ".venv",
                        "venv",
                        "__pycache__",
                        "node_modules",
                        "build",
                        "dist",
                    }

                    saved_files = 0

                    try:
                        for uploaded_file in uploaded_folder:
                            relative_name = Path(
                                uploaded_file.name
                            )

                            if any(
                                part in skipped_folders
                                for part in relative_name.parts
                            ):
                                continue

                            if (
                                relative_name.is_absolute()
                                or ".." in relative_name.parts
                            ):
                                continue

                            destination = (
                                project_path / relative_name
                            ).resolve()

                            if not str(destination).startswith(
                                str(project_root)
                            ):
                                continue

                            destination.parent.mkdir(
                                parents=True,
                                exist_ok=True,
                            )

                            destination.write_bytes(
                                uploaded_file.getvalue()
                            )

                            saved_files += 1

                        if saved_files == 0:
                            st.error(
                                "No supported project files were found."
                            )
                        else:
                            st.info(
                                f"Scanning {saved_files} files..."
                            )

                            run_scan(project_path)

                    except Exception as error:
                        st.error(
                            f"Folder scan failed: {error}"
                        )


elif page == "Vulnerability Details":
    st.title("Vulnerability Details")

    if not st.session_state.scan_report:
        show_no_report_message()
    else:
        findings = findings_to_dataframe(
            st.session_state.scan_report
        )

        if findings.empty:
            st.success(
                "No vulnerabilities were detected."
            )
        else:
            filter_one, filter_two, filter_three = st.columns(3)

            with filter_one:
                severity_filter = st.multiselect(
                    "Severity",
                    options=[
                        "CRITICAL",
                        "HIGH",
                        "MEDIUM",
                        "LOW",
                    ],
                    default=[
                        "CRITICAL",
                        "HIGH",
                        "MEDIUM",
                        "LOW",
                    ],
                )

            with filter_two:
                category_options = sorted(
                    findings["category"]
                    .dropna()
                    .unique()
                    .tolist()
                )

                category_filter = st.multiselect(
                    "Category",
                    options=category_options,
                    default=category_options,
                )

            with filter_three:
                search_text = st.text_input(
                    "Search file, issue or rule",
                )

            filtered = findings[
                findings["severity"].isin(severity_filter)
                & findings["category"].isin(category_filter)
            ]

            if search_text.strip():
                search_value = search_text.lower()

                search_mask = filtered.astype(str).apply(
                    lambda row: row.str.lower()
                    .str.contains(
                        search_value,
                        regex=False,
                    )
                    .any(),
                    axis=1,
                )

                filtered = filtered[search_mask]

            st.dataframe(
                filtered,
                use_container_width=True,
                hide_index=True,
            )

            st.write(
                f"Displaying **{len(filtered)}** "
                f"of **{len(findings)}** findings."
            )


elif page == "CI/CD Security Gate":
    st.title("CI/CD Security Gate")

    if not st.session_state.policy_result:
        show_no_report_message()
    else:
        policy_result = st.session_state.policy_result
        scan_report = st.session_state.scan_report

        decision_card(
            policy_result.get("decision", "PASS")
        )

        st.write("")

        source_status = (
            "Passed"
            if policy_result.get("source_code_count", 0) == 0
            else "Issues Found"
        )

        dependency_status = (
            "Passed"
            if policy_result.get("dependency_count", 0) == 0
            else "Failed"
        )

        secret_status = (
            "Passed"
            if policy_result.get("secret_count", 0) == 0
            else "Failed"
        )

        gate_rows = pd.DataFrame(
            [
                {
                    "Security Stage": "Source Code Scan",
                    "Result": source_status,
                },
                {
                    "Security Stage": "Dependency Scan",
                    "Result": dependency_status,
                },
                {
                    "Security Stage": "Secret Detection",
                    "Result": secret_status,
                },
                {
                    "Security Stage": "Policy Evaluation",
                    "Result": policy_result.get(
                        "ci_status",
                        "BUILD ALLOWED",
                    ),
                },
            ]
        )

        st.dataframe(
            gate_rows,
            use_container_width=True,
            hide_index=True,
        )

        st.subheader("Applied Security Policy")

        st.code(
            """
Critical vulnerabilities > 0  → BLOCK BUILD
Secrets detected > 0           → BLOCK BUILD
Security score below 60        → BLOCK BUILD
High vulnerabilities > 2      → MANUAL REVIEW
Security score from 60 to 79   → MANUAL REVIEW
Security score from 80 to 100  → ALLOW BUILD
            """,
            language="text",
        )

        st.subheader("Pipeline Result")

        st.write(
            f"**Target:** {scan_report.get('target', 'Unknown')}"
        )

        st.write(
            f"**Files scanned:** "
            f"{scan_report.get('files_scanned', 0)}"
        )

        st.write(
            f"**Security score:** "
            f"{policy_result.get('security_score', 100)}/100"
        )

        st.write(
            f"**Final pipeline decision:** "
            f"{policy_result.get('ci_status', 'BUILD ALLOWED')}"
        )


elif page == "Reports":
    st.title("Security Reports")

    if not st.session_state.scan_report:
        show_no_report_message()
    else:
        scan_report = st.session_state.scan_report
        policy_result = st.session_state.policy_result

        summary = create_summary_report(
            scan_report,
            policy_result,
        )

        findings = findings_to_dataframe(scan_report)

        summary_json = json.dumps(
            summary,
            indent=2,
        ).encode("utf-8")

        scan_json = json.dumps(
            scan_report,
            indent=2,
        ).encode("utf-8")

        policy_json = json.dumps(
            policy_result,
            indent=2,
        ).encode("utf-8")

        findings_csv = findings.to_csv(
            index=False,
        ).encode("utf-8")

        st.subheader("Report Summary")

        summary_table = pd.DataFrame(
            {
                "Field": [
                    "Security Score",
                    "Decision",
                    "CI Status",
                    "Files Scanned",
                    "Total Findings",
                    "Critical Issues",
                    "High Issues",
                    "Medium Issues",
                    "Low Issues",
                    "Secrets Detected",
                    "Dependency Issues",
                ],
                "Value": [
                    summary.get("security_score"),
                    summary.get("decision"),
                    summary.get("ci_status"),
                    summary.get("files_scanned"),
                    summary.get("total_findings"),
                    summary.get("critical_issues"),
                    summary.get("high_issues"),
                    summary.get("medium_issues"),
                    summary.get("low_issues"),
                    summary.get("secrets_detected"),
                    summary.get("dependency_issues"),
                ],
            }
        )
        summary_table["Value"] = summary_table["Value"].astype(str)

        st.dataframe(
            summary_table,
            use_container_width=True,
            hide_index=True,
        )

        first, second = st.columns(2)

        with first:
            st.download_button(
                "Download Security Summary",
                data=summary_json,
                file_name="security_summary.json",
                mime="application/json",
                use_container_width=True,
            )

            st.download_button(
                "Download Full Scan JSON",
                data=scan_json,
                file_name="latest_scan.json",
                mime="application/json",
                use_container_width=True,
            )

        with second:
            st.download_button(
                "Download Findings CSV",
                data=findings_csv,
                file_name="security_findings.csv",
                mime="text/csv",
                use_container_width=True,
            )

            st.download_button(
                "Download CI Policy Result",
                data=policy_json,
                file_name="policy_result.json",
                mime="application/json",
                use_container_width=True,
            )