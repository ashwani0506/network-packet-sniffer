# Network Packet Sniffer

A beginner-to-intermediate cybersecurity project built with Python, Scapy, Tkinter, and threading. It captures live TCP, UDP, and ICMP packets from the local machine and displays them in a real-time desktop dashboard.

This project is for ethical educational and defensive learning only. Use it only on systems and networks where you have permission.

## Features

- Live packet capture with Scapy
- TCP, UDP, and ICMP protocol detection
- Real-time packet table with timestamp, source IP, destination IP, protocol, and packet length
- Start Capture, Stop Capture, and Clear Logs controls
- Packet counter
- Protocol filter for All, TCP, UDP, and ICMP
- Export logs to TXT or CSV
- Dark/light mode toggle
- Threaded capture so the GUI stays responsive
- Windows-friendly error messages for missing Npcap or administrator permissions

## Folder Structure

```text
packet_sniffer/
|
├── main.py
├── sniffer/
│   ├── packet_sniffer.py
│   ├── packet_parser.py
│
├── gui/
│   ├── dashboard.py
│
├── logs/
├── requirements.txt
├── README.md
```

## Installation

1. Install Python 3.11 or newer.
2. Install Npcap on Windows from the official Npcap website.
3. During Npcap installation, enable WinPcap API-compatible mode if available.
4. Open a terminal in the project folder.
5. Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

6. Install dependencies:

```powershell
pip install -r requirements.txt
```

## How To Run

From inside the `packet_sniffer` folder:

```powershell
python main.py
```

For live capture on Windows, run the terminal as Administrator. If Npcap is missing or permissions are not high enough, the app will launch but packet capture may fail with a helpful error message.

## Screenshots

Add screenshots here after running the application:

```text
screenshots/dashboard-dark.png
screenshots/dashboard-light.png
```

## Resume-Ready Project Description

Built a Python-based network packet sniffer with a Tkinter cybersecurity dashboard for real-time defensive traffic inspection. The application uses Scapy to capture TCP, UDP, and ICMP packets, parses packet metadata into structured records, displays live logs in a responsive GUI, and supports filtering plus TXT/CSV export. Implemented threaded packet capture to keep the interface responsive and added Windows-oriented error handling for Npcap and administrator permission issues.

## Cybersecurity Concepts Explained

### Packet Sniffing

Packet sniffing is the process of capturing network packets as they move through a network interface. Defensive teams use packet analysis to troubleshoot connectivity, identify suspicious traffic, and understand how systems communicate.

### IP Addresses

Each captured packet includes a source IP and destination IP. These fields show where traffic came from and where it is going.

### TCP

TCP is a connection-oriented protocol commonly used by web browsing, SSH, email, and many application services. It focuses on reliable delivery.

### UDP

UDP is connectionless and often used for DNS, streaming, gaming, and voice/video traffic. It is faster but does not guarantee delivery in the same way TCP does.

### ICMP

ICMP is commonly used for diagnostics, such as `ping`. It helps systems report network reachability and error conditions.

### Defensive Use

This tool does not inject packets, scan targets, exploit systems, or evade detection. It only observes selected local traffic metadata for learning and defensive analysis.

## Troubleshooting

- If the GUI opens but capture fails, install Npcap and restart the terminal as Administrator.
- If you see `Sniffing and sending packets is not available at layer 2`, Npcap is missing or unavailable to Python.
- If no packets appear, generate safe local traffic by opening a website or running `ping 8.8.8.8`.
- If Scapy import fails, confirm your virtual environment is active and run `pip install -r requirements.txt`.
