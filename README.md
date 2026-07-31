# AI-Powered Network Packet Analyzer & IDS

An advanced, real-time Network Packet Analyzer and Intrusion Detection System (IDS) built with Python. This tool captures network traffic, decodes multiple protocols, and utilizes YARA rules and Machine Learning to detect malicious activities and network anomalies.

## 🚀 Features

*   **Real-time Packet Sniffing:** Captures and analyzes IPv4/IPv6, TCP, UDP, ICMP, DNS, ARP, and various other L2/L3 protocols using `scapy`[cite: 1].
*   **Deep Packet Inspection (DPI):** Extracts and displays raw hex/ASCII payload data and detailed protocol headers.
*   **Malware Detection (YARA):** Integrates `yara-python` to scan packet payloads against custom rulesets (e.g., Valhalla rules) to detect malware signatures and exploits[cite: 2, 8].
*   **AI/ML Anomaly Detection:** Uses `scikit-learn`'s **Isolation Forest** algorithm to detect behavioral anomalies based on flow size and packet intervals.
*   **Encrypted Traffic Analysis:** Identifies encrypted traffic (TLS, SSH, VPN) and calculates payload entropy to detect suspicious high-entropy packets[cite: 2].
*   **Intuitive GUI:** Features a clean Tkinter-based graphical user interface with color-coded packet displays and split-pane views for raw data and scan reports[cite: 4].

## 🛠️ Prerequisites

Before running this application, ensure you have the following installed:
*   Python 3.8+
*   **Npcap** or **WinPcap** (Required for Windows users to capture packets).
*   Administrative / Root privileges (Required for packet sniffing).

## 📦 Installation

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/yourusername/your-repo-name.git](https://github.com/yourusername/your-repo-name.git)
   cd your-repo-name