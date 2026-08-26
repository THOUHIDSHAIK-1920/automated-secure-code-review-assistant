"""
Design and Implementation of a Cross-Language Source Code Translator
Streamlit Academic Dashboard Application
"""

import streamlit as st
import pandas as pd
import json
import time

from core.translator import TranslatorPipeline
from utils.samples import SAMPLE_PROGRAMS
from utils.visualizer import ASTVisualizer
from utils.styles import load_custom_css

# Page Configuration
st.set_page_config(
    page_title="Cross-Language Source Code Translator",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load Custom CSS Theme
st.markdown(load_custom_css(), unsafe_allow_html=True)

# Initialize Session State
if 'history' not in st.session_state:
    st.session_state.history = []

if 'source_code' not in st.session_state:
    st.session_state.source_code = SAMPLE_PROGRAMS['Python']['Factorial Calculator']

if 'last_result' not in st.session_state:
    st.session_state.last_result = None

# Instantiate Compiler Translator Pipeline
@st.cache_resource
def get_translator_pipeline():
    return TranslatorPipeline()

translator_pipeline = get_translator_pipeline()

# Hero Header Banner
st.markdown("""
<div class="hero-container">
    <div class="hero-title">⚡ Design and Implementation of a Cross-Language Source Code Translator</div>
    <div class="hero-subtitle">Academic Compiler Design & Translation System • Python | C | C++ | Java</div>
    <div class="pipeline-pills">
        <span class="pill-step">1. Source Code</span> <span class="pill-arrow">➔</span>
        <span class="pill-step">2. Lexical Analysis</span> <span class="pill-arrow">➔</span>
        <span class="pill-step">3. Syntax Analysis</span> <span class="pill-arrow">➔</span>
        <span class="pill-step">4. AST Construction</span> <span class="pill-arrow">➔</span>
        <span class="pill-step">5. Intermediate Code (TAC)</span> <span class="pill-arrow">➔</span>
        <span class="pill-step">6. Target Code Generation</span>
    </div>
</div>
""", unsafe_allow_html=True)

# Navigation Tabs
tabs = st.tabs([
    "🏠 Overview & Architecture",
    "💻 Translator Workbench",
    "🔍 Compiler Pipeline Inspection",
    "📜 Translation History",
    "🎓 Academic Report & Viva Guide"
])

# ----------------------------------------------------
# TAB 1: OVERVIEW & ARCHITECTURE
# ----------------------------------------------------
with tabs[0]:
    st.markdown("### 📌 Project Abstract & Purpose")
    st.info("""
    **Abstract:** 
    This project presents a multi-pass cross-language source code translator designed using foundational compiler design concepts.
    Unlike superficial text replaces or basic translators, this system processes source programs through a complete multi-stage compilation pipeline:
    lexical tokenization, syntax parsing into an Abstract Syntax Tree (AST), Three-Address Code (TAC) Intermediate Representation generation, and target code synthesis.
    
    The system supports **Python, C, C++, and Java**, enabling seamless translation between dynamic and statically typed language subsets.
    """)

    st.markdown("---")
    st.markdown("### 🏗️ Compiler Pipeline Architecture")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown("""
        #### 1. Lexical Analyzer (Lexer)
        * Reads raw source stream
        * Emits typed `Token` objects (Keywords, Identifiers, Operators, Literals)
        * Tracks line numbers and column offsets
        """)
        st.markdown("""
        #### 4. AST Construction
        * Structural representation of program logic
        * Classifies statements, loops, conditionals, and expressions
        * Facilitates type inference across languages
        """)

    with col2:
        st.markdown("""
        #### 2. Syntax Analyzer (Parser)
        * Recursive descent / grammar-based parser
        * Validates programming language syntax
        * Constructs concrete syntax hierarchy
        """)
        st.markdown("""
        #### 5. Intermediate Representation (IR)
        * Emits Three-Address Code (TAC) quadruples
        * Decouples source syntax from target syntax
        * Simplifies code optimization and translation
        """)

    with col3:
        st.markdown("""
        #### 3. Type Inference Engine
        * Maps dynamically inferred types to static types
        * Resolves integer, float/double, boolean, string types
        * Normalizes variable definitions
        """)
        st.markdown("""
        #### 6. Target Code Generation
        * Language-specific code synthesis backends
        * Emits valid target code (C `#include`, Java `public class Main`, Python indentation)
        """)

    st.markdown("---")
    st.markdown("### 🌐 Supported Language Combinations Matrix")
    
    matrix_data = {
        "Source \\ Target": ["Python", "C", "C++", "Java"],
        "Python": ["✅ Native", "✅ Full Support", "✅ Full Support", "✅ Full Support"],
        "C": ["✅ Full Support", "✅ Native", "✅ Full Support", "✅ Full Support"],
        "C++": ["✅ Full Support", "✅ Full Support", "✅ Native", "✅ Full Support"],
        "Java": ["✅ Full Support", "✅ Full Support", "✅ Full Support", "✅ Native"]
    }
    st.table(pd.DataFrame(matrix_data))

# ----------------------------------------------------
# TAB 2: TRANSLATOR WORKBENCH
# ----------------------------------------------------
with tabs[1]:
    st.markdown("### 💻 Interactive Source Code Translator")

    # Control Sidebar / Options Bar
    c_opt1, c_opt2, c_opt3 = st.columns([1.5, 1.5, 3])

    with c_opt1:
        source_lang = st.selectbox("Source Language", ["Python", "C", "C++", "Java"], index=0, key="sb_src")

    with c_opt2:
        target_lang = st.selectbox("Target Language", ["C++", "C", "Java", "Python"], index=0, key="sb_tgt")

    with c_opt3:
        sample_options = ["Custom Input"] + list(SAMPLE_PROGRAMS.get(source_lang, {}).keys())
        selected_sample = st.selectbox("Load Sample Program", sample_options, index=1 if len(sample_options) > 1 else 0)

    # Handle Sample Selection
    if selected_sample != "Custom Input" and selected_sample in SAMPLE_PROGRAMS.get(source_lang, {}):
        sample_code = SAMPLE_PROGRAMS[source_lang][selected_sample]
        if st.session_state.source_code != sample_code:
            st.session_state.source_code = sample_code

    # File Uploader
    uploaded_file = st.file_uploader("Or Upload Source File (.py, .c, .cpp, .java, .txt)", type=["py", "c", "cpp", "java", "txt"])
    if uploaded_file is not None:
        file_contents = uploaded_file.getvalue().decode("utf-8")
        st.session_state.source_code = file_contents
        st.success(f"Loaded {uploaded_file.name} successfully!")

    # Code Editor Grid
    col_left, col_right = st.columns(2)

    with col_left:
        st.markdown(f"#### 📝 Source Code ({source_lang})")
        src_code_input = st.text_area(
            "Source Code Input",
            value=st.session_state.source_code,
            height=380,
            key="input_code_area"
        )
        st.caption(f"Lines: {len(src_code_input.splitlines())} | Characters: {len(src_code_input)}")

    # Translate Execution Trigger
    translate_clicked = st.button("🚀 Translate Source Code", type="primary", use_container_width=True)

    if translate_clicked or st.session_state.last_result is None:
        with st.spinner("Processing compilation pipeline... (Lexing ➔ Parsing ➔ AST ➔ IR ➔ CodeGen)"):
            res = translator_pipeline.translate(src_code_input, source_lang, target_lang)
            st.session_state.last_result = res
            st.session_state.source_code = src_code_input

            # Log to History if translated
            if res.success and src_code_input.strip():
                st.session_state.history.append({
                    "timestamp": time.strftime("%H:%M:%S"),
                    "source_lang": source_lang,
                    "target_lang": target_lang,
                    "source_lines": len(src_code_input.splitlines()),
                    "target_lines": len(res.translated_code.splitlines()),
                    "exec_time_ms": res.metrics.get("execution_time_ms", 0),
                    "source_code": src_code_input,
                    "translated_code": res.translated_code
                })

    res = st.session_state.last_result

    with col_right:
        st.markdown(f"#### ⚡ Translated Code ({target_lang})")
        if res and res.success:
            file_ext_map = {'python': 'py', 'c': 'c', 'c++': 'cpp', 'java': 'java'}
            target_ext = file_ext_map.get(target_lang.lower(), 'txt')

            st.code(res.translated_code, language=target_lang.lower())
            
            # Action Buttons
            st.download_button(
                label=f"💾 Download Generated {target_lang} Code (translated_code.{target_ext})",
                data=res.translated_code,
                file_name=f"translated_code.{target_ext}",
                mime="text/plain",
                use_container_width=True
            )
        elif res and not res.success:
            st.markdown(f'<div class="error-badge">❌ <b>Translation Error:</b><br>{res.error_message}</div>', unsafe_allow_html=True)
        else:
            st.info("Click 'Translate Source Code' to run translation.")

# ----------------------------------------------------
# TAB 3: COMPILER PIPELINE INSPECTION
# ----------------------------------------------------
with tabs[2]:
    st.markdown("### 🔍 Compiler Pipeline Deep-Dive & Inspection")
    res = st.session_state.last_result

    if not res:
        st.warning("Please execute a translation in the 'Translator Workbench' tab first to inspect the pipeline.")
    else:
        p_tab1, p_tab2, p_tab3, p_tab4 = st.tabs([
            "🔤 1. Lexical Analysis (Tokens)",
            "🌳 2. Syntax Analysis & AST",
            "⚙️ 3. Intermediate Representation (TAC)",
            "📊 4. Translation Metrics"
        ])

        # Subtab 1: Lexical Tokens
        with p_tab1:
            st.markdown("#### 🔤 Lexical Tokens Stream")
            st.caption("The Lexical Analyzer tokenizes the raw source code into atomic Tokens with line/column metadata.")

            if res.tokens:
                token_data = [{
                    "Index": idx + 1,
                    "Token Type": tok.type,
                    "Lexeme Value": repr(tok.value),
                    "Line": tok.line,
                    "Column": tok.column
                } for idx, tok in enumerate(res.tokens)]
                
                tok_df = pd.DataFrame(token_data)
                
                c_tok1, c_tok2 = st.columns([3, 1])
                with c_tok1:
                    st.dataframe(tok_df, use_container_width=True, height=350)
                with c_tok2:
                    st.markdown("##### Token Breakdown")
                    st.json(res.token_counts)
            else:
                st.info("No token data available.")

        # Subtab 2: AST Visualization
        with p_tab2:
            st.markdown("#### 🌳 Abstract Syntax Tree (AST)")
            st.caption("Visual representation of the syntactic hierarchy generated by the syntax analyzer.")

            if res.ast:
                viz = ASTVisualizer(res.ast)
                try:
                    dot_graph = viz.to_dot()
                    st.graphviz_chart(dot_graph, use_container_width=True)
                except Exception as e:
                    st.info("Rendering text tree view fallback...")

                with st.expander("📄 View AST JSON Structure"):
                    st.markdown(viz.to_html_tree(), unsafe_allow_html=True)
            else:
                st.info("No AST generated due to parsing error.")

        # Subtab 3: TAC Intermediate Code
        with p_tab3:
            st.markdown("#### ⚙️ Three-Address Code (TAC) Quadruples")
            st.caption("Machine/language-agnostic Intermediate Representation used to decouple source and target languages.")

            if res.ir_instructions:
                ir_data = [{
                    "Step": idx + 1,
                    "Operation (op)": instr.op,
                    "Argument 1": instr.arg1,
                    "Argument 2": instr.arg2,
                    "Result Register": instr.result,
                    "TAC Instruction String": str(instr)
                } for idx, instr in enumerate(res.ir_instructions)]

                st.dataframe(pd.DataFrame(ir_data), use_container_width=True)
            else:
                st.info("No IR instructions generated.")

        # Subtab 4: Translation Statistics
        with p_tab4:
            st.markdown("#### 📊 Compiler Metrics & Performance")
            m = res.metrics or {}

            m1, m2, m3, m4, m5 = st.columns(5)
            with m1:
                st.markdown(f'<div class="metric-card"><div class="metric-value">{m.get("execution_time_ms", 0)} ms</div><div class="metric-label">Execution Time</div></div>', unsafe_allow_html=True)
            with m2:
                st.markdown(f'<div class="metric-card"><div class="metric-value">{m.get("token_count", 0)}</div><div class="metric-label">Token Count</div></div>', unsafe_allow_html=True)
            with m3:
                st.markdown(f'<div class="metric-card"><div class="metric-value">{m.get("ast_node_count", 0)}</div><div class="metric-label">AST Node Count</div></div>', unsafe_allow_html=True)
            with m4:
                st.markdown(f'<div class="metric-card"><div class="metric-value">{m.get("ast_depth", 0)}</div><div class="metric-label">AST Depth</div></div>', unsafe_allow_html=True)
            with m5:
                st.markdown(f'<div class="metric-card"><div class="metric-value">{m.get("line_diff", 0)}</div><div class="metric-label">Line Delta</div></div>', unsafe_allow_html=True)

# ----------------------------------------------------
# TAB 4: TRANSLATION HISTORY
# ----------------------------------------------------
with tabs[3]:
    st.markdown("### 📜 Session Translation History")
    st.caption("Log of source code translations performed in the current interactive session.")

    if not st.session_state.history:
        st.info("No translations recorded in this session yet.")
    else:
        hist_df = pd.DataFrame([{
            "Time": h["timestamp"],
            "Source Lang": h["source_lang"],
            "Target Lang": h["target_lang"],
            "Source Lines": h["source_lines"],
            "Target Lines": h["target_lines"],
            "Time (ms)": h["exec_time_ms"]
        } for h in st.session_state.history])

        st.dataframe(hist_df, use_container_width=True)

        if st.button("🗑️ Clear Session History"):
            st.session_state.history = []
            st.experimental_rerun()

# ----------------------------------------------------
# TAB 5: ACADEMIC REPORT & VIVA GUIDE
# ----------------------------------------------------
with tabs[4]:
    st.markdown("### 🎓 Academic Project Review & Viva Preparation Guide")
    
    st.markdown("""
    #### 📚 Project Quick Reference
    * **Project Title:** Design and Implementation of a Cross-Language Source Code Translator
    * **Primary Domain:** Compiler Design, Programming Language Processing, AST Transformations
    * **Technologies Used:** Python 3.14, Streamlit, PLY / Lexer Parsing Algorithms, Graphviz, Pandas
    """)

    st.markdown("---")
    st.markdown("### 💡 Frequently Asked Viva Questions & Model Answers")

    viva_qa = [
        ("Q1: What is a Cross-Language Source Code Translator (Source-to-Source Compiler)?",
         "A Source-to-Source Compiler (or Transpiler) is a system that takes source code written in one high-level programming language (e.g., Python) and translates it into an equivalent high-level programming language (e.g., C++ or Java) while preserving structural and semantic program logic."),

        ("Q2: Why do we generate an Abstract Syntax Tree (AST) instead of doing direct string replacement?",
         "Direct string replacement fails because programming languages have fundamentally different grammars, type rules, scope structures, and control flow syntax. An AST abstracts the code into a language-neutral structural tree hierarchy, allowing target code backends to accurately synthesize target code."),

        ("Q3: What role does Intermediate Representation (TAC - Three-Address Code) play?",
         "Three-Address Code (TAC) decomposes complex expressions and statements into simple quadruples (result = arg1 op arg2). TAC decouples M source languages from N target languages, reducing M×N translation complexity down to M + N compiler passes."),

        ("Q4: How does the system handle dynamic typing (Python) vs static typing (C/C++/Java)?",
         "The parser incorporates a static type inference engine. When parsing Python variable declarations (e.g., x = 10 or y = 5.5), the engine inspects literal data types and binary expression operands to infer whether the variable should be mapped to `int`, `double`, `boolean`, or `String` in target C/C++/Java code."),

        ("Q5: What are the main phases of a traditional compiler implemented in this project?",
         "1. Lexical Analysis (Tokenization)\n2. Syntax Analysis (Parsing)\n3. Abstract Syntax Tree (AST) Construction\n4. Type Inference\n5. Intermediate Representation (TAC Generation)\n6. Target Code Generation"),

        ("Q6: How are C/C++/Java header files and main functions generated when translating from Python?",
         "The target code generator backends inspect top-level AST statements. If loose statements exist outside function blocks, the C/C++/Java generators automatically construct standard wrapper blocks (`int main() { ... return 0; }` or `public class Main { public static void main(String[] args) { ... } }`) and emit appropriate `#include` or `import` headers."),

        ("Q7: What happens when an unsupported code construct or syntax error is submitted?",
         "The parser catches unexpected tokens or mismatched grammatical structures and throws a descriptive `ParseError` detailing the exact line and column number, preventing execution of invalid translations.")
    ]

    for question, answer in viva_qa:
        with st.expander(f"❓ {question}"):
            st.markdown(f"**Answer:**\n{answer}")
