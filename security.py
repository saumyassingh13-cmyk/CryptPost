

import json
from pathlib import Path
from datetime import datetime, timezone


# Locate project folders
BASE_DIR = Path(__file__).parent
INPUT_FILE = BASE_DIR / "reports" / "analysis_output.json"
OUTPUT_FILE = BASE_DIR / "reports" / "security_output.json"


# TLS versions that should no longer be used
LEGACY_TLS_VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1"
}


# Examples of weak or obsolete cipher suites.
# This is a limited detection list, not a complete cipher audit.
WEAK_CIPHER_SUITES = {
    "0x0000": "NULL encryption",
    "0x0001": "NULL encryption",
    "0x0002": "NULL encryption",
    "0x0003": "Export RC4",
    "0x0004": "RC4",
    "0x0005": "RC4",
    "0x0006": "Export RC2",
    "0x0008": "Export DES",
    "0x0009": "DES",
    "0x000a": "3DES"
}


def add_finding(findings, session_id, severity,
                issue, description, recommendation):

    findings.append({
        "session_id": session_id,
        "severity": severity,
        "issue": issue,
        "description": description,
        "recommendation": recommendation
    })


def analyze_security(data):

    findings = []
    sessions = data.get("sessions", [])

    if not isinstance(sessions, list):
        raise ValueError("'sessions' must be a list.")

    email_protocols = ["SMTP", "IMAP", "POP"]

    for session in sessions:

        protocol = session.get("protocol", "Unknown")
        tls = session.get("tls") or {}
        session_id = session.get("session_id", "Unknown")

        if not isinstance(tls, dict):
            tls = {}

        tls_detected = tls.get("detected", False)

        # 1. Check email sessions for missing TLS metadata
        if protocol in email_protocols and not tls_detected:

            add_finding(
                findings,
                session_id,
                "Medium",
                "TLS not observed",
                "No TLS metadata was observed in this email "
                "session. This does not prove that the traffic "
                "was unencrypted.",
                "Check the capture and verify that TLS or "
                "STARTTLS protection is configured."
            )

        # 2. Check for legacy TLS versions
        for version in tls.get("versions", []):

            normalized_version = str(version).lower()

            if normalized_version in LEGACY_TLS_VERSIONS:

                version_name = LEGACY_TLS_VERSIONS[
                    normalized_version
                ]

                add_finding(
                    findings,
                    session_id,
                    "Medium",
                    "Legacy TLS version observed",
                    f"{version_name} ({version}) was observed. "
                    "This protocol version is obsolete.",
                    "Configure the mail server to use modern "
                    "TLS versions, preferably TLS 1.2 or TLS 1.3."
                )

        # 3. Check for potentially weak cipher suites
        for cipher in tls.get("cipher_suites", []):

            normalized_cipher = str(cipher).lower()

            if normalized_cipher in WEAK_CIPHER_SUITES:

                cipher_name = WEAK_CIPHER_SUITES[
                    normalized_cipher
                ]

                add_finding(
                    findings,
                    session_id,
                    "High",
                    "Potentially weak cipher suite observed",
                    f"Cipher suite {cipher} was observed. "
                    f"It is associated with {cipher_name}.",
                    "Verify the negotiated cipher suite and "
                    "disable obsolete or weak encryption options."
                )

        # 4. Check whether certificate metadata was observed
        if tls_detected and not tls.get(
            "certificate_observed", False
        ):

            add_finding(
                findings,
                session_id,
                "Low",
                "Certificate metadata not observed",
                "TLS was detected, but certificate metadata "
                "was not observed in this capture. The capture "
                "may not contain the certificate exchange.",
                "Check whether the capture includes the TLS "
                "handshake and certificate messages."
            )

    # Prepare severity summary
    severity_summary = {
        "High": sum(
            1 for finding in findings
            if finding["severity"] == "High"
        ),
        "Medium": sum(
            1 for finding in findings
            if finding["severity"] == "Medium"
        ),
        "Low": sum(
            1 for finding in findings
            if finding["severity"] == "Low"
        )
    }

    # Prepare final report
    report = {
        "analysis_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_sessions_reviewed": len(sessions),

        "total_findings": len(findings),

        "severity_summary": severity_summary,

        "findings": findings
    }

    return report


def main():

    print("CRYPTPOST Security Analyzer")
    print("---------------------------")

    try:

        if not INPUT_FILE.exists():
            raise FileNotFoundError(
                "analysis_output.json was not found "
                "inside the reports folder."
            )

        print("Reading analyzer output...")

        with open(
            INPUT_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        print("Checking security information...")

        report = analyze_security(data)

        OUTPUT_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with open(
            OUTPUT_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4
            )

        print("\nSecurity analysis completed!")

        print(
            "Sessions reviewed:",
            report["total_sessions_reviewed"]
        )

        print(
            "Potential findings:",
            report["total_findings"]
        )

        print("\nSeverity summary:")

        for severity, count in report[
            "severity_summary"
        ].items():

            print(f"{severity}: {count}")

        print("\nReport saved at:")
        print(OUTPUT_FILE)

    except Exception as error:

        print("\nAn error occurred:")
        print(error)


if __name__ == "__main__":
    main()

