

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
    page_title="CRYPTPOST",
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


# ---------------------------------
# CREATE REQUIRED FOLDERS
# ---------------------------------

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
# HEADER
# ---------------------------------

st.title("🔐 CRYPTPOST")

st.subheader(
    "Network Traffic & Email Security Analyzer"
)

st.write(
    "Upload a network capture file to inspect "
    "packets, email protocols and potential security issues."
)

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

    st.success(
        f"Selected file: {uploaded_file.name}"
    )

    if st.button("🚀 Analyze PCAP", type="primary"):

        if not ANALYZER.exists():
            st.error("analyzer.py was not found.")
            st.stop()

        if not SECURITY_ANALYZER.exists():
            st.error("security.py was not found.")
            st.stop()

        if not Path(TSHARK_PATH).exists():
            st.error("TShark was not found at the configured path.")
            st.stop()

        # Save uploaded file
        safe_name = Path(uploaded_file.name).name

        pcap_path = UPLOAD_DIR / safe_name

        pcap_path.write_bytes(uploaded_file.getvalue())

        # Remove old reports so stale results are not displayed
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

                st.code(
                    result.stdout + "\n" + result.stderr
                )

                st.stop()

            if not ANALYSIS_FILE.exists():
                st.error("The analyzer did not generate its JSON report.")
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

                st.code(
                    result.stdout + "\n" + result.stderr
                )

                st.stop()

            if not SECURITY_FILE.exists():
                st.error("Security report was not generated.")
                st.stop()

            st.success(
                "Security analysis completed successfully!"
            )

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


# ---------------------------------
# NETWORK OVERVIEW
# ---------------------------------

st.header("📊 Network Analysis Overview")

email_sessions = sum(
    1 for session in sessions
    if session.get("protocol") in ["SMTP", "IMAP", "POP"]
)

col1, col2, col3 = st.columns(3)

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
    email_sessions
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

        st.dataframe(
            protocol_df,
            use_container_width=True,
            hide_index=True
        )

    with col2:

        st.bar_chart(
            protocol_df.set_index("Protocol")
        )


st.divider()


# ---------------------------------
# SESSION DETAILS
# ---------------------------------

st.header("🌐 Network Session Details")

if sessions:

    rows = []

    for session in sessions:

        rows.append({

            "Session ID": session.get("session_id"),

            "Protocol": session.get("protocol"),

            "Source IP": session.get("source_ip"),

            "Destination IP": session.get("destination_ip"),

            "Destination Port": session.get("destination_port"),

            "Packets": session.get("packet_count"),

            "TLS Detected": session.get("tls", {}).get(
                "detected", False
            )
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
# TLS INFORMATION
# ---------------------------------

st.header("🔒 TLS Security Information")

tls_sessions = [
    session for session in sessions
    if session.get("tls", {}).get("detected", False)
]

st.metric(
    "Sessions with TLS Metadata",
    len(tls_sessions)
)

if tls_sessions:

    tls_rows = []

    for session in tls_sessions:

        tls = session.get("tls", {})

        tls_rows.append({

            "Session ID": session.get("session_id"),

            "TLS Versions": ", ".join(
                tls.get("versions", [])
            ),

            "Cipher Suites": ", ".join(
                tls.get("cipher_suites", [])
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
# SECURITY FINDINGS
# ---------------------------------

st.header("🛡️ Security Findings")

if security is None:

    st.warning(
        "Security report not found. "
        "Upload and analyze a PCAP file."
    )

else:

    findings = security.get("findings", [])

    summary = security.get("severity_summary", {})

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Findings",
        security.get("total_findings", len(findings))
    )

    col2.metric("High", summary.get("High", 0))

    col3.metric("Medium", summary.get("Medium", 0))

    col4.metric("Low", summary.get("Low", 0))

    if findings:

        st.dataframe(
            pd.DataFrame(findings),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.success(
            "No potential security findings generated."
        )


st.divider()


# ---------------------------------
# REPORT DOWNLOAD
# ---------------------------------

st.header("📥 Download Reports")

col1, col2 = st.columns(2)

with col1:

    if ANALYSIS_FILE.exists():

        st.download_button(
            "Download Analysis Report",
            data=ANALYSIS_FILE.read_bytes(),
            file_name="analysis_output.json",
            mime="application/json"
        )

with col2:

    if SECURITY_FILE.exists():

        st.download_button(
            "Download Security Report",
            data=SECURITY_FILE.read_bytes(),
            file_name="security_output.json",
            mime="application/json"
        )


st.caption(
    "CRYPTPOST | Network Traffic and Email Security Analysis"
)

st.caption(
    "Findings are heuristic indicators based on captured metadata, "
    "not a complete security audit."
)
