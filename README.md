![App Preview](preview.png)

# Network Packet Analyzer & IDS
# Network Packet Analyzer & IDS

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

   ## 🛠️ Step-by-Step Installation & Running Guide

Follow these steps to set up and run the Packet Sniffer & IDS on your local machine:

### 📌 Step 1: Install Npcap (Required for Windows)
Scapy requires **Npcap** to capture live network packets on Windows.
1. Download the installer from the [Official Npcap Website](https://npcap.com/#download).
2. During installation, make sure to check the option: **"Install Npcap in WinPcap API-compatible Mode"**.

---

### 📌 Step 2: Clone the Repository
Open your Terminal or Command Prompt and run:
```bash
git clone [https://github.com/ANIONAgithub/Packet-Sniffer-IDS.git](https://github.com/ANIONAgithub/Packet-Sniffer-IDS.git)
cd Packet-Sniffer-IDS
```

---

### 📌 Step 3: Install Dependencies
Install all required Python libraries using the `requirements.txt` file:
```bash
pip install -r requirements.txt
```

---

### 📌 Step 4: Run the Application
Since packet sniffing requires raw socket access, you must run the application with **Administrator / Root privileges**.

* **On Windows:**
  1. Search for `cmd` in the Start Menu.
  2. Right-click on **Command Prompt** and select **"Run as Administrator"**.
  3. Navigate to the project directory and run:
     ```cmd
     python gui1.py
     ```

* **On Linux / macOS:**
  ```bash
  sudo python3 gui1.py
  ```

---

## 🔍 GUI Overview

* **Packet List Pane:** Displays live captured packets. Malicious/anomalous packets are highlighted in **Red**, while clean packets alternate between **Sky Blue** and **Blue**.
* **Raw Data Pane:** Displays Hex and ASCII dump of the selected packet's payload.
* **Report Pane:** Provides a detailed inspection report, including YARA match results, threat intelligence, and ML anomaly scores.

---

## ⚠️ Troubleshooting & Notes

* **Wi-Fi Interface:** The default network interface is set to `"Wi-Fi"`. If you are using Ethernet or a different network adapter, update the interface name in `capture.py`.
* **YARA Rules:** Ensure `valhalla-rules.yar` remains in the root folder for signature scanning to function properly.

---

## ⚠️ Disclaimer
This tool is developed for **educational and defensive security research purposes only**. Do not use it on networks without authorization.
