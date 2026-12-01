
# 🔐 CRYPTPOST

### Network Traffic Analysis and Email Security Monitoring Tool

CRYPTPOST is a Python-based project designed to analyse network capture files and identify email-related traffic and potential security concerns.

## 🚀 Features

- Upload PCAP and PCAPNG files.
- Analyse network packets using TShark.
- Identify SMTP, IMAP and POP traffic.
- Extract TLS-related metadata.
- Detect selected potential security issues.
- Display network analysis through a Streamlit dashboard.
- Generate downloadable JSON reports.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Streamlit | Interactive dashboard |
| TShark | Network packet analysis |
| Pandas | Data handling |
| JSON | Storing analysis results |
| Wireshark | Network traffic inspection |

## 🏗️ Project Workflow

1. User uploads a PCAP/PCAPNG file.
2. The analyzer processes the capture using TShark.
3. Network information is saved in `analysis_output.json`.
4. The security module examines the analysis results.
5. Security findings are saved in `security_output.json`.
6. The Streamlit dashboard displays the results.

## 📂 Project Structure

```text
CRYPTPOST/
│
├── analyzer.py
├── security.py
├── app.py
├── uploads/
├── reports/
├── README.md
└── .gitignore
```

## 👥 Team Contributions

### Person 1 – Packet Analyzer
- Developed the PCAP analysis module.
- Integrated TShark.
- Extracted network session and protocol information.

### Person 2 – Security Analysis
- Developed security checks.
- Identified selected TLS and cipher-suite concerns.
- Generated security findings and recommendations.

### Person 3 – Frontend Developer
- Developed the Streamlit dashboard.
- Implemented PCAP file uploading.
- Connected the dashboard to the analyzer and security modules.
- Displayed metrics, charts, tables and security findings.
- Implemented JSON report downloads.
- Tested the dashboard using sample PCAP files.

## ▶️ How to Run

### 1. Install dependencies

```bash
pip install streamlit pandas
```

Install Wireshark and ensure TShark is available on your system.

### 2. Run the dashboard

```bash
streamlit run app.py
```

### 3. Open the application

```text
http://localhost:8501
```

## ⚠️ Disclaimer

CRYPTPOST is an educational project and uses basic heuristic security checks. Its findings and security score should not be treated as a professional security audit or certification.

## 📌 Project Status

Student project – development and testing.
