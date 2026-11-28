
import streamlit as st
import pandas as pd

from modules.ai_agent import investigate_email


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==================================================
# CUSTOM STYLING
# ==================================================

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    .block-container {
        padding-top: 2rem;
    }

    .main-title {
        font-size: 38px;
        font-weight: 800;
        color: #ffffff;
    }

    .subtitle {
        color: #a0aec0;
        font-size: 16px;
    }

    .risk-card {
        padding: 20px;
        border-radius: 12px;
        background-color: #1e293b;
        text-align: center;
    }

    .stButton button {
        width: 100%;
        border-radius: 8px;
        height: 48px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)


# ==================================================
# SIDEBAR
# ==================================================

with st.sidebar:

    st.title("🛡️ PhishGuard AI")

    st.caption("AI-Powered Phishing Investigation")

    st.divider()

    st.subheader("Investigation Tools")

    st.write("📧 Email Analysis")
    st.write("🔗 URL Intelligence")
    st.write("🌐 Threat Intelligence")
    st.write("📊 Risk Assessment")
    st.write("🤖 Gemini AI Reports")

    st.divider()

    st.subheader("System Status")

    st.success("Email Analyzer")
    st.success("URL Analyzer")
    st.success("Risk Engine")
    st.success("LangGraph Workflow")

    st.info("Gemini and VirusTotal are configured in your local environment.")

    st.divider()

    st.caption("PhishGuard AI | Academic Project")


# ==================================================
# MAIN HEADER
# ==================================================

st.markdown(
    '<div class="main-title">🛡️ PhishGuard AI</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'Intelligent phishing detection, threat intelligence '
    'and automated security investigation.'
    '</div>',
    unsafe_allow_html=True
)

st.divider()


# ==================================================
# EMAIL INPUT
# ==================================================

st.subheader("📧 Email Investigation")

st.write(
    "Paste the complete suspicious email below, "
    "including its sender, subject and message body."
)

sample_email = """From: Security Team <security-alert@example.invalid>
To: user@example.com
Subject: Urgent action required - Your account will be blocked

Dear Customer,

We detected unusual activity on your account.

Please verify your account immediately to avoid
account suspension.

Click here:
http://198.51.100.25/verify-account

Thank you,
Security Team
"""

email_input = st.text_area(
    "Paste suspicious email",
    value="",
    height=250,
    placeholder="From: sender@example.com\nSubject: Suspicious email\n\nPaste email content here..."
)


# ==================================================
# INVESTIGATION SETTINGS
# ==================================================

st.subheader("⚙️ Investigation Settings")

col1, col2 = st.columns(2)

with col1:

    use_threat_intel = st.checkbox(
        "Enable VirusTotal threat intelligence",
        value=False,
        help="Queries existing VirusTotal URL reports. URLs are sent to VirusTotal, so do not use this option for confidential internal links."
    )

with col2:

    st.caption(
        "Gemini AI generates the final investigation report."
    )


st.warning(
    "Only analyze emails you are authorized to inspect. "
    "VirusTotal lookups share the queried URL with an external service. "
    "This application does not open suspicious links or execute attachments."
)


# ==================================================
# ANALYZE BUTTON
# ==================================================

analyze_button = st.button(
    "🔍 Analyze Email",
    type="primary",
    use_container_width=True
)


# ==================================================
# INVESTIGATION PROCESS
# ==================================================

if analyze_button:

    if not email_input.strip():

        st.error("Please paste an email before starting the investigation.")

    else:

        try:

            with st.spinner(
                "PhishGuard AI is investigating the email..."
            ):

                result = investigate_email(
                    email_input,
                    use_threat_intel=use_threat_intel
                )

            st.session_state["investigation_result"] = result

            st.success("Investigation completed successfully!")

        except Exception as error:

            st.error(f"Investigation failed: {error}")


# ==================================================
# DISPLAY INVESTIGATION RESULTS
# ==================================================

if "investigation_result" in st.session_state:

    result = st.session_state["investigation_result"]

    email_result = result.get("email_result", {})
    url_results = result.get("url_results", [])
    threat_results = result.get("threat_results", [])
    risk_result = result.get("risk_result", {})

    risk_score = risk_result.get("risk_score", 0)
    risk_level = risk_result.get("risk_level", "Unknown")

    st.divider()

    st.header("📊 Investigation Results")


    # ----------------------------------------------
    # RISK OVERVIEW
    # ----------------------------------------------

    st.subheader("Overall Risk Assessment")

    col1, col2, col3 = st.columns(3)

    with col1:

        st.metric(
            "Risk Score",
            f"{risk_score}/100"
        )

    with col2:

        st.metric(
            "Risk Level",
            risk_level
        )

    with col3:

        st.metric(
            "Extracted URLs",
            len(url_results)
        )

    st.progress(
        max(0, min(float(risk_score) / 100, 1.0))
    )

    if risk_level == "High":

        st.error("High risk: Significant warning indicators detected.")

    elif risk_level == "Medium":

        st.warning("Medium risk: Suspicious indicators require investigation.")

    elif risk_level == "Low":

        st.success(
            "Low risk: Few configured warning indicators detected. "
            "This does not prove the email is safe."
        )

    else:

        st.info("Risk level could not be determined.")


    # ----------------------------------------------
    # EMAIL DETAILS
    # ----------------------------------------------

    st.divider()

    st.subheader("📧 Email Analysis")

    col1, col2 = st.columns(2)

    with col1:

        st.write("**Sender**")

        st.write(
            email_result.get("sender_email", "Unknown")
        )

    with col2:

        st.write("**Subject**")

        st.write(
            email_result.get("subject", "No subject")
        )

    st.write("**Suspicious phrases detected**")

    phrases = email_result.get("suspicious_phrases", [])

    if phrases:

        for phrase in phrases:

            st.warning(phrase)

    else:

        st.info("No configured suspicious phrases detected.")


    # ----------------------------------------------
    # URL ANALYSIS
    # ----------------------------------------------

    st.divider()

    st.subheader("🔗 URL Analysis")

    if url_results:

        for index, item in enumerate(url_results, start=1):

            with st.expander(
                f"URL {index}: {item.get('url', 'Unknown')}"
            ):

                st.write(
                    "**Domain:**",
                    item.get("domain", "Unknown")
                )

                st.write(
                    "**URL Risk Score:**",
                    item.get("risk_score", 0)
                )

                st.write(
                    "**Risk Level:**",
                    item.get("risk_level", "Unknown")
                )

                st.write("**Findings:**")

                for finding in item.get("findings", []):

                    st.write(f"• {finding}")

    else:

        st.info("No URLs were extracted from this email.")


    # ----------------------------------------------
    # VIRUSTOTAL RESULTS
    # ----------------------------------------------

    st.divider()

    st.subheader("🌐 Threat Intelligence")

    if not use_threat_intel:

        st.info("VirusTotal lookup was disabled for this investigation.")

    elif threat_results:

        for index, item in enumerate(threat_results, start=1):

            with st.expander(f"Threat Intelligence Result {index}"):

                st.write("**URL:**", item.get("url", "Unknown"))

                status = item.get("status", "unknown")

                st.write("**Status:**", status)

                if status == "success":

                    col1, col2, col3 = st.columns(3)

                    with col1:
                        st.metric(
                            "Malicious",
                            item.get("malicious", 0)
                        )

                    with col2:
                        st.metric(
                            "Suspicious",
                            item.get("suspicious", 0)
                        )

                    with col3:
                        st.metric(
                            "Harmless",
                            item.get("harmless", 0)
                        )

                else:

                    st.info(
                        "No usable VirusTotal reputation result. "
                        "This does not mean the URL is safe."
                    )

    else:

        st.info("No threat intelligence results are available.")


    # ----------------------------------------------
    # RISK EVIDENCE
    # ----------------------------------------------

    st.divider()

    st.subheader("📋 Risk Evidence")

    evidence = risk_result.get("evidence", [])

    if evidence:

        evidence_df = pd.DataFrame(evidence)

        st.dataframe(
            evidence_df,
            use_container_width=True,
            hide_index=True
        )

    st.caption(
        risk_result.get(
            "warning",
            "Risk scores are heuristic assessments, not probabilities."
        )
    )


    # ----------------------------------------------
    # GEMINI AI REPORT
    # ----------------------------------------------

    st.divider()

    st.header("🤖 Gemini AI Investigation Report")

    report = result.get(
        "report",
        "No AI report was generated."
    )

    st.markdown(report)

    st.download_button(
        label="📥 Download Investigation Report",
        data=report,
        file_name="PhishGuard_Investigation_Report.txt",
        mime="text/plain"
    )


    # ----------------------------------------------
    # RAW INVESTIGATION DATA
    # ----------------------------------------------

    with st.expander("View Complete Investigation Data"):

        st.json(result)


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.caption(
    "PhishGuard AI | AI-Powered Phishing Investigation System | "
    "Academic Project"
)
