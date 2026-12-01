

import json
from pathlib import Path
from datetime import datetime, timezone


# Locate the project folders
BASE_DIR = Path(__file__).parent
INPUT_FILE = BASE_DIR / "reports" / "analysis_output.json"
OUTPUT_FILE = BASE_DIR / "reports" / "security_output.json"


def analyze_security(data):

    findings = []
    sessions = data.get("sessions", [])

    for session in sessions:

        protocol = session.get("protocol", "Unknown")
        tls = session.get("tls", {})
        session_id = session.get("session_id", "Unknown")

        # Check whether TLS was observed in an email session
        if protocol in ["SMTP", "IMAP", "POP"]:

            if not tls.get("detected", False):

                findings.append({
                    "session_id": session_id,
                    "severity": "Medium",
                    "issue": "TLS not observed",
                    "description": (
                        "No TLS metadata was observed in this "
                        "email session. This does not prove that "
                        "the traffic was unencrypted."
                    ),
                    "recommendation": (
                        "Check the capture and verify that TLS "
                        "or STARTTLS protection is configured."
                    )
                })

        # Check whether TLS versions were identified
        for version in tls.get("versions", []):

            if str(version).lower() in ["0x0301", "0x0302"]:

                findings.append({
                    "session_id": session_id,
                    "severity": "Medium",
                    "issue": "Legacy TLS version observed",
                    "description": (
                        f"A legacy TLS version value "
                        f"({version}) was observed."
                    ),
                    "recommendation": (
                        "Verify the negotiated TLS version and "
                        "consider disabling TLS 1.0 and TLS 1.1."
                    )
                })

    # Prepare the security report
    report = {

        "analysis_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_sessions_reviewed": len(sessions),

        "total_findings": len(findings),

        "severity_summary": {
            "High": sum(
                1 for f in findings
                if f["severity"] == "High"
            ),
            "Medium": sum(
                1 for f in findings
                if f["severity"] == "Medium"
            ),
            "Low": sum(
                1 for f in findings
                if f["severity"] == "Low"
            )
        },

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

        print("\nReport saved at:")
        print(OUTPUT_FILE)

    except Exception as error:

        print("\nAn error occurred:")
        print(error)


if __name__ == "__main__":
    main()
