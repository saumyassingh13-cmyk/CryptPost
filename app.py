

import json
import subprocess
import sys

from pathlib import Path

import pandas as pd
import streamlit as st


# ---------------------------------
# PROJECT CONFIGURATION
# ---------------------------------

st.set_page_config(
    page_title="CRYPTPOST Security Dashboard",
    page_icon="🔐",
    layout="wide"
)

BASE_DIR = Path(__file__).parent
REPORTS_DIR = BASE_DIR / "reports"
UPLOAD_DIR = BASE_DIR / "uploads"

ANALYZER = BASE_DIR / "analyzer.py"
SECURITY_ANALYZER = BASE_DIR / "security.py"

ANALYSIS_FILE = REPORTS_DIR / "analysis_output.json"
SECURITY_FILE = REPORTS_DIR / "security_output.json"

TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

REPORTS_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(exist_ok=True)


# ---------------------------------
# LOAD JSON
# ---------------------------------

def load_json(path):

    if not path.exists():
        return None

    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError):
        return None


# ---------------------------------
# SECURITY SCORE
# ---------------------------------

def calculate_security_score(findings):

    penalties = {
        "High": 25,
        "Medium": 12,
        "Low": 5
    }

    total_penalty = sum(
        penalties.get(finding.get("severity"), 0)
        for finding in findings
    )

    return max(0, 100 - total_penalty)


# ---------------------------------
# HEADER
# ---------------------------------

st.title("🔐 CRYPTPOST")

st.subheader(
    "Network Traffic & Email Security Analyzer"
)

st.write(
    "Analyze network captures, identify email protocols, "
    "inspect TLS metadata and detect potential security risks."
)

st.caption("CRYPTPOST | Security Monitoring Prototype")

st.divider()


# ---------------------------------
# PCAP UPLOAD
# ---------------------------------

st.header("📁 Upload Network Capture")

uploaded_file = st.file_uploader(
    "Choose a PCAP, PCAPNG, or CAP file",
    type=["pcap", "pcapng", "cap"]
)

if uploaded_file is not None:

    st.success(f"Selected file: {uploaded_file.name}")

    if st.button("🚀 Analyze PCAP", type="primary"):

        if not ANALYZER.exists():
            st.error("analyzer.py was not found.")
            st.stop()

        if not SECURITY_ANALYZER.exists():
            st.error("security.py was not found.")
            st.stop()

        if not Path(TSHARK_PATH).exists():
            st.error("TShark was not found.")
            st.stop()

        safe_name = Path(uploaded_file.name).name
        pcap_path = UPLOAD_DIR / safe_name

        pcap_path.write_bytes(uploaded_file.getvalue())

        ANALYSIS_FILE.unlink(missing_ok=True)
        SECURITY_FILE.unlink(missing_ok=True)

        try:

            with st.spinner("Analyzing network packets..."):

                result = subprocess.run(
                    [
                        sys.executable,
                        str(ANALYZER),
                        str(pcap_path)
                    ],
                    capture_output=True,
                    text=True
                )

            if result.returncode != 0:
                st.error("PCAP analysis failed.")
                st.code(result.stdout + "\n" + result.stderr)
                st.stop()

            if not ANALYSIS_FILE.exists():
                st.error("Analysis JSON report was not generated.")
                st.stop()

            st.success("PCAP analysis completed!")

            with st.spinner("Checking security information..."):

                result = subprocess.run(
                    [
                        sys.executable,
                        str(SECURITY_ANALYZER)
                    ],
                    capture_output=True,
                    text=True
                )

            if result.returncode != 0:
                st.error("Security analysis failed.")
                st.code(result.stdout + "\n" + result.stderr)
                st.stop()

            if not SECURITY_FILE.exists():
                st.error("Security report was not generated.")
                st.stop()

            st.success("Security analysis completed!")

            st.rerun()

        except Exception as error:
            st.error(f"An error occurred: {error}")


st.divider()


# ---------------------------------
# LOAD REPORTS
# ---------------------------------

analysis = load_json(ANALYSIS_FILE)
security = load_json(SECURITY_FILE)

if analysis is None:

    st.info(
        "Upload a PCAP file and click Analyze PCAP "
        "to generate your first report."
    )

    st.stop()


metadata = analysis.get("metadata", {})
sessions = analysis.get("sessions", [])

if not isinstance(sessions, list):
    sessions = []


findings = []

if security is not None:
    findings = security.get("findings", [])

if not isinstance(findings, list):
    findings = []


# ---------------------------------
# NETWORK OVERVIEW
# ---------------------------------

st.header("📊 Network Analysis Overview")

email_protocols = ["SMTP", "IMAP", "POP"]

email_sessions = [
    session for session in sessions
    if session.get("protocol") in email_protocols
]

tls_sessions = [
    session for session in sessions
    if (session.get("tls") or {}).get("detected", False)
]

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Total Packets",
    metadata.get("total_packets", 0)
)

col2.metric(
    "Total Sessions",
    metadata.get("total_sessions", len(sessions))
)

col3.metric(
    "Email Sessions",
    len(email_sessions)
)

col4.metric(
    "TLS Sessions",
    len(tls_sessions)
)


st.divider()


# ---------------------------------
# SECURITY SCORE
# ---------------------------------

st.header("🛡️ Security Score")

if security is None:

    st.warning("Security report is not available yet.")

else:

    score = calculate_security_score(findings)

    col1, col2 = st.columns([1, 2])

    with col1:

        st.metric(
            "Finding-based Security Score",
            f"{score}/100"
        )

        st.progress(score / 100)

    with col2:

        if len(findings) == 0:
            st.success(
                "No potential security findings were generated."
            )

        elif score >= 70:
            st.info(
                "Some potential security issues were detected. "
                "Review the findings below."
            )

        elif score >= 40:
            st.warning(
                "Multiple potential security issues were detected. "
                "Review the recommendations."
            )

        else:
            st.error(
                "Several serious indicators were detected. "
                "Investigate the findings."
            )

    st.caption(
        "Prototype score: 100 minus 25 points per High finding, "
        "12 per Medium finding and 5 per Low finding. "
        "This is a simple heuristic, not a certified security rating."
    )


st.divider()


# ---------------------------------
# EMAIL PROTOCOL ANALYSIS
# ---------------------------------

st.header("📨 Email Protocol Analysis")

protocol_counts = {}

for session in sessions:

    protocol = session.get("protocol", "Unknown")

    protocol_counts[protocol] = (
        protocol_counts.get(protocol, 0) + 1
    )


if protocol_counts:

    protocol_df = pd.DataFrame(
        list(protocol_counts.items()),
        columns=["Protocol", "Sessions"]
    )

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Protocol Summary")

        st.dataframe(
            protocol_df,
            use_container_width=True,
            hide_index=True
        )

    with col2:

        st.subheader("Protocol Distribution")

        st.bar_chart(
            protocol_df.set_index("Protocol")
        )

else:

    st.info("No protocol information available.")


st.divider()


# ---------------------------------
# SECURITY SEVERITY CHART
# ---------------------------------

st.header("📈 Security Findings by Severity")

summary = {
    "High": 0,
    "Medium": 0,
    "Low": 0
}

for finding in findings:

    severity = finding.get("severity", "Low")

    if severity in summary:
        summary[severity] += 1


severity_df = pd.DataFrame(
    {
        "Severity": ["High", "Medium", "Low"],
        "Findings": [
            summary["High"],
            summary["Medium"],
            summary["Low"]
        ]
    }
)

col1, col2, col3 = st.columns(3)

col1.metric("High", summary["High"])
col2.metric("Medium", summary["Medium"])
col3.metric("Low", summary["Low"])

st.bar_chart(
    severity_df.set_index("Severity")
)


st.divider()


# ---------------------------------
# NETWORK SESSION DETAILS
# ---------------------------------

st.header("🌐 Network Session Details")

if sessions:

    rows = []

    for session in sessions:

        tls = session.get("tls") or {}

        rows.append({

            "Session ID": session.get("session_id", "Unknown"),

            "Protocol": session.get("protocol", "Unknown"),

            "Source IP": session.get("source_ip", "Unknown"),

            "Destination IP": session.get(
                "destination_ip", "Unknown"
            ),

            "Source Port": session.get("source_port", "Unknown"),

            "Destination Port": session.get(
                "destination_port", "Unknown"
            ),

            "Packets": session.get("packet_count", 0),

            "TLS Detected": tls.get("detected", False)

        })

    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No sessions found.")


st.divider()


# ---------------------------------
# TLS SECURITY INFORMATION
# ---------------------------------

st.header("🔒 TLS Security Information")

st.metric(
    "Sessions with TLS Metadata",
    len(tls_sessions)
)

if tls_sessions:

    tls_rows = []

    for session in tls_sessions:

        tls = session.get("tls") or {}

        tls_rows.append({

            "Session ID": session.get("session_id"),

            "TLS Versions": ", ".join(
                map(str, tls.get("versions", []))
            ),

            "Cipher Suites": ", ".join(
                map(str, tls.get("cipher_suites", []))
            ),

            "Certificate Observed": tls.get(
                "certificate_observed", False
            )

        })

    st.dataframe(
        pd.DataFrame(tls_rows),
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No TLS metadata detected.")


st.divider()


# ---------------------------------
# SECURITY FINDINGS AND RECOMMENDATIONS
# ---------------------------------

st.header("🚨 Security Findings & Recommendations")

if security is None:

    st.warning("Security report not found.")

elif findings:

    for index, finding in enumerate(findings, start=1):

        severity = finding.get("severity", "Unknown")

        issue = finding.get("issue", "Unknown issue")

        with st.expander(
            f"{index}. {severity}: {issue}",
            expanded=True
        ):

            st.write(
                "**Session ID:**",
                finding.get("session_id", "Unknown")
            )

            st.write(
                "**Description:**",
                finding.get("description", "Not available")
            )

            st.write(
                "**Recommendation:**",
                finding.get("recommendation", "Not available")
            )

else:

    st.success(
        "No potential security findings were generated."
    )


st.divider()


# ---------------------------------
# DOWNLOAD REPORTS
# ---------------------------------

st.header("📥 Download Reports")

col1, col2 = st.columns(2)

with col1:

    if ANALYSIS_FILE.exists():

        st.download_button(
            "📄 Download Analysis Report",
            data=ANALYSIS_FILE.read_bytes(),
            file_name="analysis_output.json",
            mime="application/json"
        )

with col2:

    if SECURITY_FILE.exists():

        st.download_button(
            "🛡️ Download Security Report",
            data=SECURITY_FILE.read_bytes(),
            file_name="security_output.json",
            mime="application/json"
        )


# ---------------------------------
# FOOTER
# ---------------------------------

st.divider()

st.caption(
    "CRYPTPOST | Network Traffic and Email Security Analysis"
)

st.caption(
    "This project uses heuristic analysis of captured network "
    "metadata. Findings are indicators for investigation, "
    "not proof of vulnerabilities or a complete security audit."
)
