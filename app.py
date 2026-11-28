
import streamlit as st
import pandas as pd

from modules.ai_agent import investigate_email
from modules.history_manager import (
    initialize_database,
    save_investigation,
    get_investigations,
    get_investigation_by_id
)
from modules.analytics import display_analytics
from modules.pdf_report import create_pdf_report


# =========================================================
# PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

initialize_database()


# =========================================================
# CUSTOM CSS
# =========================================================

st.markdown("""
<style>

/* MAIN BACKGROUND */

.stApp {
    background: #f4f7fc;
}

/* SIDEBAR */

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #101d36 0%, #172c4d 55%, #1b365d 100%);
    border-right: 1px solid #29466d;
}

[data-testid="stSidebar"] > div:first-child {
    padding-top: 1.5rem;
}

[data-testid="stSidebar"] * {
    color: #edf4ff;
}

/* SIDEBAR BRAND */

.sidebar-brand {
    padding: 12px 10px 22px 10px;
    text-align: left;
}

.brand-icon {
    font-size: 38px;
    margin-bottom: 8px;
}

.brand-name {
    font-size: 25px;
    font-weight: 850;
    color: #ffffff;
    letter-spacing: -0.6px;
}

.brand-subtitle {
    color: #a9bfdc;
    font-size: 12px;
    margin-top: 5px;
    line-height: 1.5;
}

.sidebar-divider {
    border-top: 1px solid #355071;
    margin: 12px 0 20px 0;
}

.sidebar-section {
    color: #8fa9cb !important;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1.4px;
    padding: 5px 10px 10px 10px;
}

/* RADIO NAVIGATION */

[data-testid="stSidebar"] div[role="radiogroup"] {
    gap: 9px;
}

[data-testid="stSidebar"] div[role="radiogroup"] label {
    background: rgba(255,255,255,0.045);
    border: 1px solid rgba(255,255,255,0.07);
    border-radius: 11px;
    padding: 12px 13px;
    transition: all 0.2s ease;
}

[data-testid="stSidebar"] div[role="radiogroup"] label:hover {
    background: rgba(68, 139, 235, 0.22);
    border-color: #4e8ee2;
}

/* Hide radio circles */

[data-testid="stSidebar"] div[role="radiogroup"] label > div:first-child {
    display: none;
}

[data-testid="stSidebar"] div[role="radiogroup"] label p {
    color: #e6efff !important;
    font-size: 14px;
    font-weight: 650;
}

/* SIDEBAR FOOTER */

.sidebar-footer {
    background: rgba(255,255,255,0.07);
    border: 1px solid rgba(255,255,255,0.10);
    border-radius: 12px;
    padding: 13px;
    margin-top: 25px;
}

.sidebar-footer-title {
    color: #ffffff;
    font-size: 13px;
    font-weight: 750;
}

.sidebar-footer-text {
    color: #a9bfdc;
    font-size: 11px;
    line-height: 1.6;
    margin-top: 5px;
}

/* MAIN CONTENT */

.main-title {
    font-size: 35px;
    font-weight: 850;
    color: #142b4d;
    margin-bottom: 3px;
}

.subtitle {
    color: #718096;
    font-size: 14px;
    margin-bottom: 24px;
}

.hero {
    background: linear-gradient(115deg, #173b70, #287bd0);
    padding: 28px;
    border-radius: 17px;
    color: white;
    margin-bottom: 25px;
    box-shadow: 0 8px 22px rgba(29, 83, 145, 0.14);
}

.hero h2 {
    color: white;
    font-size: 25px;
    margin-bottom: 8px;
}

.hero p {
    color: #e3efff;
    margin-bottom: 0;
    font-size: 14px;
}

.section-title {
    color: #18365d;
    font-size: 21px;
    font-weight: 800;
    margin-top: 22px;
    margin-bottom: 12px;
}

/* METRICS */

div[data-testid="stMetric"] {
    background: white;
    border: 1px solid #e5eaf2;
    padding: 17px;
    border-radius: 13px;
    box-shadow: 0 3px 12px rgba(20,45,80,0.04);
}

/* BUTTONS */

div.stButton > button {
    border-radius: 9px;
    font-weight: 650;
    min-height: 42px;
}

div[data-testid="stDownloadButton"] button {
    border-radius: 9px;
    font-weight: 650;
    min-height: 43px;
}

/* EMAIL TEXT AREA */

textarea {
    background: #ffffff !important;
    color: #172b4d !important;
    border-radius: 10px !important;
}

/* EXPANDERS */

div[data-testid="stExpander"] {
    background: white;
    border: 1px solid #e5eaf2;
    border-radius: 10px;
}

/* DATAFRAMES */

div[data-testid="stDataFrame"] {
    border-radius: 10px;
}

/* FOOTER */

.footer {
    text-align: center;
    color: #718096;
    padding: 15px;
    font-size: 12px;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# SESSION STATE
# =========================================================

if "last_result" not in st.session_state:
    st.session_state.last_result = None

if "last_saved_id" not in st.session_state:
    st.session_state.last_saved_id = None

if "email_input" not in st.session_state:
    st.session_state.email_input = ""


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def get_risk_color(level):
    colors = {
        "High": "#dc3545",
        "Medium": "#e69a16",
        "Low": "#198754"
    }
    return colors.get(level, "#64748b")


def display_investigation(result, case_id=None):

    email_result = result.get("email_result") or {}
    url_results = result.get("url_results") or []
    threat_results = result.get("threat_results") or []
    risk_result = result.get("risk_result") or {}

    score = risk_result.get("score", 0)
    level = risk_result.get("level", "Unknown")

    st.markdown("---")
    st.markdown(
        '<div class="section-title">📊 Investigation Overview</div>',
        unsafe_allow_html=True
    )

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Risk Score", f"{score}/100")

    with col2:
        st.markdown("**Risk Classification**")
        st.markdown(
            f"<h3 style='color:{get_risk_color(level)}'>{level}</h3>",
            unsafe_allow_html=True
        )

    with col3:
        st.metric("URLs Detected", len(url_results))

    with col4:
        st.metric("Threat Intel Checks", len(threat_results))

    # EMAIL DETAILS

    st.markdown(
        '<div class="section-title">📧 Email Information</div>',
        unsafe_allow_html=True
    )

    with st.container(border=True):
        st.write(f"**Sender:** {email_result.get('sender', 'Not available')}")
        st.write(f"**Subject:** {email_result.get('subject', 'Not available')}")

        phrases = email_result.get("suspicious_phrases", [])

        if phrases:
            st.warning("Suspicious phrases: " + ", ".join(map(str, phrases)))
        else:
            st.success("No configured suspicious phrases detected.")

    # URL ANALYSIS

    st.markdown(
        '<div class="section-title">🔗 URL Analysis</div>',
        unsafe_allow_html=True
    )

    if url_results:
        for index, url_data in enumerate(url_results, start=1):

            with st.expander(
                f"URL {index}: {url_data.get('url', 'Unknown URL')}"
            ):
                st.write(f"**Domain:** {url_data.get('domain', 'N/A')}")
                st.write(f"**Valid URL:** {url_data.get('valid', 'N/A')}")
                st.write(f"**Risk Score:** {url_data.get('risk_score', 0)}")
                st.write(f"**Risk Level:** {url_data.get('risk_level', 'Unknown')}")

                indicators = url_data.get("indicators", [])

                if indicators:
                    st.write("**Indicators:**")
                    for indicator in indicators:
                        st.write(f"• {indicator}")
                else:
                    st.write("No configured URL indicators detected.")
    else:
        st.info("No URLs were found in this email.")

    # THREAT INTELLIGENCE

    st.markdown(
        '<div class="section-title">🌐 Threat Intelligence</div>',
        unsafe_allow_html=True
    )

    if threat_results:
        for index, threat in enumerate(threat_results, start=1):
            with st.expander(f"Threat Intelligence Result {index}"):
                st.json(threat)
    else:
        st.info(
            "Threat intelligence was not enabled or no results were available."
        )

    # RISK EVIDENCE

    st.markdown(
        '<div class="section-title">⚖️ Risk Assessment Evidence</div>',
        unsafe_allow_html=True
    )

    evidence = risk_result.get("evidence", [])

    if evidence:
        st.dataframe(
            pd.DataFrame(evidence),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No individual risk evidence items were recorded.")

    st.caption(
        risk_result.get(
            "warning",
            "The risk score is a heuristic assessment, not proof that an email is safe or malicious."
        )
    )

    # AI REPORT

    st.markdown(
        '<div class="section-title">🤖 AI Investigation Report</div>',
        unsafe_allow_html=True
    )

    report = result.get("report", "No report generated.")

    with st.container(border=True):
        st.markdown(report)

    # DOWNLOADS

    st.markdown(
        '<div class="section-title">📥 Download Investigation Report</div>',
        unsafe_allow_html=True
    )

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            "📄 Download Text Report",
            data=str(report),
            file_name=f"PhishGuard_Case_{case_id or 'report'}.txt",
            mime="text/plain",
            use_container_width=True
        )

    with col2:
        try:
            pdf_bytes = create_pdf_report(result, case_id=case_id)

            st.download_button(
                "📕 Download PDF Report",
                data=pdf_bytes,
                file_name=f"PhishGuard_Case_{case_id or 'report'}.pdf",
                mime="application/pdf",
                use_container_width=True
            )

        except Exception as error:
            st.error(f"PDF generation failed: {error}")

    # PERFORMANCE

    timings = result.get("stage_timings", {})

    if timings:
        st.markdown(
            '<div class="section-title">⚡ Investigation Performance</div>',
            unsafe_allow_html=True
        )

        timing_rows = [
            {
                "Stage": name.replace("_", " ").title(),
                "Time (seconds)": round(value, 3)
            }
            for name, value in timings.items()
        ]

        st.dataframe(
            pd.DataFrame(timing_rows),
            use_container_width=True,
            hide_index=True
        )


# =========================================================
# SIDEBAR
# =========================================================

with st.sidebar:

    st.markdown("""
    <div class="sidebar-brand">
        <div class="brand-icon">🛡️</div>
        <div class="brand-name">PhishGuard AI</div>
        <div class="brand-subtitle">
            Intelligent Phishing Investigation<br>
            & Threat Intelligence Assistant
        </div>
    </div>
    <div class="sidebar-divider"></div>
    <div class="sidebar-section">WORKSPACE</div>
    """, unsafe_allow_html=True)

    page = st.radio(
        "Navigation",
        [
            "🏠  Dashboard",
            "📚  Investigation History",
            "📈  Threat Analytics"
        ],
        label_visibility="collapsed"
    )

    st.markdown("""
    <div class="sidebar-divider"></div>
    <div class="sidebar-section">ABOUT THE SYSTEM</div>
    <div class="sidebar-footer">
        <div class="sidebar-footer-title">✨ AI Investigation Engine</div>
        <div class="sidebar-footer-text">
            LangGraph workflow<br>
            Gemini AI report generation<br>
            URL risk analysis<br>
            Optional VirusTotal lookup
        </div>
    </div>
    <div class="sidebar-footer">
        <div class="sidebar-footer-title">🟢 Local Application</div>
        <div class="sidebar-footer-text">
            Your investigation history is stored
            in the local SQLite database.
        </div>
    </div>
    """, unsafe_allow_html=True)


# =========================================================
# PAGE 1: DASHBOARD
# =========================================================

if page == "🏠  Dashboard":

    st.markdown(
        '<div class="main-title">PhishGuard AI Dashboard</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Investigate suspicious emails with AI-powered security analysis.</div>',
        unsafe_allow_html=True
    )

    st.markdown("""
    <div class="hero">
        <h2>🛡️ Intelligent Phishing Investigation</h2>
        <p>
        Analyze suspicious email content, inspect URLs, collect available
        threat intelligence and generate an evidence-based AI report.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown(
        '<div class="section-title">📩 Submit an Email for Investigation</div>',
        unsafe_allow_html=True
    )

    sample_email = """From: Security Team <security-alert@example.invalid>
To: user@example.com
Subject: Urgent action required

Dear User,

We detected unusual activity in your account.

Please verify your account immediately using the link below:
http://198.51.100.25/verify-account

Failure to act may result in your account being blocked.

Thank you,
Security Team
"""

    col1, col2 = st.columns(2)

    with col1:
        if st.button("🧪 Load Sample Email", use_container_width=True):
            st.session_state.email_input = sample_email

    with col2:
        if st.button("🧹 Clear Email", use_container_width=True):
            st.session_state.email_input = ""

    raw_email = st.text_area(
        "Raw Email Content",
        key="email_input",
        height=250,
        placeholder="Paste the complete suspicious email here..."
    )

    use_threat_intel = st.checkbox(
        "Enable VirusTotal Threat Intelligence Lookup",
        value=False,
        help="Looks up existing URL reports. Avoid confidential internal URLs."
    )

    if st.button(
        "🔍 Start Investigation",
        type="primary",
        use_container_width=True
    ):

        if not raw_email.strip():
            st.warning("Please paste an email before starting the investigation.")

        else:
            try:
                with st.spinner("PhishGuard AI is investigating the email..."):

                    result = investigate_email(
                        raw_email,
                        use_threat_intel=use_threat_intel
                    )

                    saved_id = save_investigation(result)

                    st.session_state.last_result = result
                    st.session_state.last_saved_id = saved_id

                st.success(
                    f"Investigation completed successfully! Case ID: {saved_id}"
                )

            except Exception as error:
                st.error(f"Investigation failed: {error}")

    if st.session_state.last_result:
        display_investigation(
            st.session_state.last_result,
            st.session_state.last_saved_id
        )


# =========================================================
# PAGE 2: INVESTIGATION HISTORY
# =========================================================

elif page == "📚  Investigation History":

    st.markdown(
        '<div class="main-title">📚 Investigation History</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Review and search your previously investigated cases.</div>',
        unsafe_allow_html=True
    )

    search_query = st.text_input("🔎 Search by sender or subject")

    risk_filter = st.selectbox(
        "Filter by Risk Level",
        ["All", "High", "Medium", "Low"]
    )

    history = get_investigations(
        search_query=search_query,
        risk_level=risk_filter
    )

    if history:

        st.dataframe(
            pd.DataFrame(history),
            use_container_width=True,
            hide_index=True
        )

        st.markdown("### 🔍 View a Previous Investigation")

        case_ids = [item["id"] for item in history]

        selected_id = st.selectbox("Select Case ID", case_ids)

        if st.button("View Investigation", use_container_width=True):

            selected_case = get_investigation_by_id(selected_id)

            if selected_case:

                st.write(f"**Case ID:** {selected_case.get('id')}")
                st.write(f"**Sender:** {selected_case.get('sender')}")
                st.write(f"**Subject:** {selected_case.get('subject')}")
                st.write(f"**Risk Score:** {selected_case.get('risk_score')}")
                st.write(f"**Risk Level:** {selected_case.get('risk_level')}")
                st.write(f"**URLs Detected:** {selected_case.get('urls_count')}")

                st.markdown("### 📝 Saved AI Report")

                saved_report = selected_case.get(
                    "report",
                    "No saved report available."
                )

                st.markdown(saved_report)

                st.download_button(
                    "📄 Download Saved Text Report",
                    data=str(saved_report),
                    file_name=f"PhishGuard_Case_{selected_id}.txt",
                    mime="text/plain"
                )

    else:
        st.info("No investigation records found yet.")


# =========================================================
# PAGE 3: THREAT ANALYTICS
# =========================================================

elif page == "📈  Threat Analytics":

    st.markdown(
        '<div class="main-title">📈 Threat Analytics</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">Understand investigation patterns and risk distribution.</div>',
        unsafe_allow_html=True
    )

    history = get_investigations()

    if history:
        display_analytics(history)
    else:
        st.info(
            "No investigation data is available yet. "
            "Run an investigation to populate your analytics dashboard."
        )


# =========================================================
# FOOTER
# =========================================================

st.markdown("---")

st.markdown("""
<div class="footer">
    🛡️ <b>PhishGuard AI</b> | Agentic AI-Powered Phishing Investigation System
    <br>
    For security analysis and educational use. Always verify findings independently.
</div>
""", unsafe_allow_html=True)
