# Network Monitor - Real-time Traffic Analysis & IDS

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg)](https://www.python.org/downloads/)
[![Platform](https://img.shields.io/badge/platform-Linux-blue)](https://www.kernel.org/)

A powerful real-time network traffic monitoring and intrusion detection system that detects port scans, DDoS attacks, suspicious ports, and malicious IPs.

## 🚀 Features

- **Real-time Packet Capture** - Live traffic analysis on any network interface
- **Port Scan Detection** - Identifies reconnaissance activities
- **DDoS Attack Detection** - Monitors packet rates for anomalies
- **Suspicious Port Monitoring** - Alerts on known backdoor/C2 ports (4444, 1337, 31337, etc.)
- **IP Blacklisting** - Built-in malicious IP database (customizable)
- **SYN Flood Detection** - Identifies potential DDoS attacks
- **ICMP Traffic Analysis** - Detects potential tunneling
- **JSON Reports** - Comprehensive monitoring reports
- **Color-coded Alerts** - Severity-based visual alerts

## 📋 Detection Capabilities

| Threat Type | Detection Method | Severity |
|-------------|------------------|----------|
| Port Scan | >50 connections/minute from single IP | HIGH |
| DDoS Attack | >1000 packets/second | CRITICAL |
| SYN Flood | >100 SYN packets/second | CRITICAL |
| Backdoor Port | Connection to suspicious ports (4444, 1337, etc.) | CRITICAL |
| Malicious IP | Blacklist match | HIGH |
| ICMP Tunneling | >50 ICMP packets/minute | MEDIUM |

## 🔧 Installation

```bash
# Clone the repository
git clone https://github.com/joshuaguda281-stack/network-monitor.git
cd network-monitor

# No external dependencies required!
# Uses only Python standard library


Usage
Requires Root previleges

# Monitor eth0 interface (most common)
sudo python3 network_monitor.py eth0

# Monitor wireless interface
sudo python3 network_monitor.py wlan0

# Monitor loopback (for testing)
sudo python3 network_monitor.py lo

🎯 Use Cases
SOC Analyst - Real-time threat monitoring

Network Administrator - Detect reconnaissance activities

Security Researcher - Analyze network traffic patterns

Home User - Monitor for suspicious outbound connections


⚙️ Configuration
Edit thresholds in the __init__ method:

self.port_scan_threshold = 50      # connections per minute
self.ddos_threshold = 1000          # packets per second
self.syn_flood_threshold = 100      # SYN packets per second

# Add custom suspicious ports
self.suspicious_ports[9999] = "Custom backdoor"

# Add to blacklist
self.blacklist["1.2.3.4"] = "Description"


📊 Requirements
Python 3.6+ (no external dependencies)

Root privileges (for packet capture)

Linux operating system (for raw socket access)

🐛 Troubleshooting
Issue	Solution
Permission denied	Run with sudo
No such device	Check interface name with ip link show
Address family not supported	Use Linux (not WSL1)
📝 License
MIT License - See LICENSE file for details.

👤 Author
Joshua Guda

GitHub: @joshuaguda281-stack

LinkedIn: Joshua Guda

⭐ Support
If this tool helped you, please star the repository!
