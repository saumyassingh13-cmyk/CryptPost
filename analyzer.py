

import csv
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

EMAIL_PORTS = {
    "SMTP": {"25", "465", "587", "2525"},
    "IMAP": {"143", "993"},
    "POP": {"110", "995"}
}


def read_packets(pcap_file):

    fields = [
        "frame.number",
        "frame.time_epoch",
        "ip.src",
        "ipv6.src",
        "tcp.srcport",
        "udp.srcport",
        "ip.dst",
        "ipv6.dst",
        "tcp.dstport",
        "udp.dstport",
        "tcp.stream",
        "udp.stream",
        "_ws.col.Protocol",
        "tls.handshake.version",
        "tls.record.version",
        "tls.handshake.ciphersuite",
        "tls.handshake.type",
        "tls.handshake.certificate"
    ]

    command = [
        TSHARK_PATH,
        "-r", str(pcap_file),
        "-T", "fields",
        "-E", "separator=|",
        "-E", "occurrence=f"
    ]

    for field in fields:
        command.extend(["-e", field])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    packets = []

    for row in csv.reader(
        result.stdout.splitlines(),
        delimiter="|"
    ):
        if len(row) < len(fields):
            row += [""] * (len(fields) - len(row))

        packet = dict(zip(fields, row))

        if packet.get("frame.number"):
            packets.append(packet)

    return packets


def detect_email_protocol(protocol_text, ports):

    protocol_text = protocol_text.upper()

    for protocol, email_ports in EMAIL_PORTS.items():

        if protocol in protocol_text:
            return protocol

        if ports.intersection(email_ports):
            return protocol

    return "Unknown"


def analyze_pcap(pcap_file):

    pcap_file = Path(pcap_file)

    if not pcap_file.exists():
        raise FileNotFoundError("PCAP file not found!")

    if not Path(TSHARK_PATH).exists():
        raise FileNotFoundError("TShark was not found!")

    packets = read_packets(pcap_file)

    sessions = defaultdict(list)

    for packet in packets:

        tcp_stream = packet.get("tcp.stream", "")
        udp_stream = packet.get("udp.stream", "")

        if tcp_stream:
            session_id = "tcp_" + tcp_stream

        elif udp_stream:
            session_id = "udp_" + udp_stream

        else:
            source_ip = (
                packet.get("ip.src")
                or packet.get("ipv6.src")
                or "unknown"
            )

            destination_ip = (
                packet.get("ip.dst")
                or packet.get("ipv6.dst")
                or "unknown"
            )

            source_port = (
                packet.get("tcp.srcport")
                or packet.get("udp.srcport")
                or "unknown"
            )

            destination_port = (
                packet.get("tcp.dstport")
                or packet.get("udp.dstport")
                or "unknown"
            )

            session_id = (
                f"packet_{packet.get('frame.number')}"
            )

        sessions[session_id].append(packet)

    session_results = []

    for session_id, session_packets in sessions.items():

        first = session_packets[0]

        protocols = [
            p.get("_ws.col.Protocol", "")
            for p in session_packets
        ]

        ports = set()

        for packet in session_packets:

            for key in [
                "tcp.srcport",
                "tcp.dstport",
                "udp.srcport",
                "udp.dstport"
            ]:

                if packet.get(key):
                    ports.add(packet[key])

        protocol_text = " ".join(protocols)

        email_protocol = detect_email_protocol(
            protocol_text,
            ports
        )

        tls_versions = []
        cipher_suites = []
        certificates = []

        for packet in session_packets:

            version = (
                packet.get("tls.handshake.version")
                or packet.get("tls.record.version")
            )

            if version and version not in tls_versions:
                tls_versions.append(version)

            cipher = packet.get(
                "tls.handshake.ciphersuite", ""
            )

            if cipher and cipher not in cipher_suites:
                cipher_suites.append(cipher)

            certificate = packet.get(
                "tls.handshake.certificate", ""
            )

            if certificate and certificate not in certificates:
                certificates.append(certificate)

        timestamps = []

        for packet in session_packets:

            try:
                timestamps.append(
                    float(packet["frame.time_epoch"])
                )
            except (ValueError, KeyError):
                pass

        start_time = None
        end_time = None

        if timestamps:

            start_time = datetime.fromtimestamp(
                min(timestamps),
                timezone.utc
            ).isoformat()

            end_time = datetime.fromtimestamp(
                max(timestamps),
                timezone.utc
            ).isoformat()

        session_results.append({

            "session_id": session_id,

            "tcp_stream": first.get("tcp.stream") or None,

            "udp_stream": first.get("udp.stream") or None,

            "protocol": email_protocol,

            "source_ip": (
                first.get("ip.src")
                or first.get("ipv6.src")
            ),

            "source_port": (
                first.get("tcp.srcport")
                or first.get("udp.srcport")
            ),

            "destination_ip": (
                first.get("ip.dst")
                or first.get("ipv6.dst")
            ),

            "destination_port": (
                first.get("tcp.dstport")
                or first.get("udp.dstport")
            ),

            "start_time": start_time,

            "end_time": end_time,

            "packet_count": len(session_packets),

            "tls": {

                "detected": bool(
                    tls_versions
                    or cipher_suites
                    or certificates
                ),

                "versions": tls_versions,

                "cipher_suites": cipher_suites,

                "certificate_observed": bool(certificates)
            }
        })

    output = {

        "metadata": {

            "file_name": pcap_file.name,

            "total_packets": len(packets),

            "total_sessions": len(session_results),

            "analysis_time": datetime.now(
                timezone.utc
            ).isoformat()
        },

        "sessions": session_results
    }

    return output


def main():

    if len(sys.argv) < 2:

        print("Please provide a PCAP file.")
        print("Example: python analyzer.py sample.pcap")
        sys.exit(1)

    try:

        print("CRYPTPOST PCAP Analyzer")
        print("-----------------------")
        print("Reading PCAP file...")

        output = analyze_pcap(sys.argv[1])

        reports_folder = (
            Path(__file__).parent / "reports"
        )

        reports_folder.mkdir(exist_ok=True)

        output_file = (
            reports_folder / "analysis_output.json"
        )

        with open(
            output_file,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(output, file, indent=4)

        print("\nAnalysis completed successfully!")

        print(
            "Total packets:",
            output["metadata"]["total_packets"]
        )

        print(
            "Total sessions:",
            output["metadata"]["total_sessions"]
        )

        print("\nJSON file saved at:")
        print(output_file)

    except Exception as error:

        print("\nAn error occurred:")
        print(error)
        sys.exit(1)


if __name__ == "__main__":
    main()
