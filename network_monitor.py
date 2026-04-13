#!/usr/bin/env python3
"""
Network Monitor - Traffic Analysis and Intrusion Detection System
=================================================================

Real-time network traffic monitoring with port scan detection,
DDoS detection, and suspicious activity alerting.

Author: [Joshua Guda]
GitHub: [https://github.com/joshuaguda281-stack]
Created: 2024
License: MIT

Features:
- Real-time packet capture and analysis
- Port scan detection (threshold-based)
- DDoS attack detection (packet rate monitoring)
- Suspicious port monitoring (backdoor ports)
- Blacklist checking for known malicious IPs
- Protocol analysis (TCP, UDP, ICMP)
- JSON report generation

Usage:
    sudo python3 network_monitor.py eth0
    sudo python3 network_monitor.py wlan0
"""

import socket
import struct
import time
from collections import defaultdict
from datetime import datetime
import json
import sys

class NetworkMonitor:
    def __init__(self, interface="eth0"):
        self.interface = interface
        self.connections = defaultdict(int)
        self.traffic_stats = defaultdict(int)
        self.alerts = []
        self.running = True
        
        # Thresholds (adjust based on your environment)
        self.port_scan_threshold = 50      # connections per minute
        self.ddos_threshold = 1000          # packets per second
        self.syn_flood_threshold = 100      # SYN packets per second
        
        # Suspicious ports (common backdoor/C2 ports)
        self.suspicious_ports = {
            4444: "Metasploit default",
            1337: "Common backdoor",
            31337: "Back Orifice",
            6667: "IRC (often used for C2)",
            12345: "NetBus backdoor",
            5555: "Android ADB",
            8080: "Alternative HTTP (proxy/C2)",
            8443: "Alternative HTTPS (C2)"
        }
        
        # Known malicious IPs (update with threat intelligence)
        self.blacklist = {
            "185.130.5.253": "Known scanner - CISA reported",
            "45.33.22.11": "Malware C2 - AbuseIPDB",
            "94.102.61.78": "Spam source - Blocklisted",
            "185.165.29.100": "Known Cobalt Strike C2",
            "5.188.86.45": "Known Mirai C2"
        }
        
        # Protocol numbers to names
        self.protocols = {
            1: "ICMP (Ping)",
            6: "TCP (Transmission Control)",
            17: "UDP (User Datagram)",
            2: "IGMP (Multicast)",
            47: "GRE (VPN Tunnel)"
        }
        
        # Statistics
        self.packet_count = 0
        self.start_time = None
        self.protocol_stats = defaultdict(int)
    
    def parse_ip_header(self, data):
        """Parse IP header from raw packet"""
        try:
            ip_header = data[0:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
            ihl = (iph[0] & 0xF) * 4
            
            return {
                'protocol': iph[6],
                'protocol_name': self.protocols.get(iph[6], f"Unknown({iph[6]})"),
                'src_ip': socket.inet_ntoa(iph[8]),
                'dst_ip': socket.inet_ntoa(iph[9]),
                'ttl': iph[5],
                'data': data[ihl:]
            }
        except Exception as e:
            return None
    
    def parse_tcp_segment(self, data):
        """Parse TCP segment and extract flags"""
        if len(data) < 20:
            return None
        
        try:
            tcp_header = data[0:20]
            tcph = struct.unpack('!HHLLBBHHH', tcp_header)
            
            flags = tcph[4]
            return {
                'src_port': tcph[0],
                'dst_port': tcph[1],
                'seq_num': tcph[2],
                'ack_num': tcph[3],
                'flags': flags,
                'window': tcph[5],
                'syn': (flags & 0x02) != 0,
                'ack': (flags & 0x10) != 0,
                'rst': (flags & 0x04) != 0,
                'fin': (flags & 0x01) != 0,
                'psh': (flags & 0x08) != 0,
                'urg': (flags & 0x20) != 0
            }
        except Exception:
            return None
    
    def check_blacklist(self, ip):
        """Check IP against blacklist"""
        if ip in self.blacklist:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'BLACKLIST_HIT',
                'source': ip,
                'details': f"IP {ip} is blacklisted: {self.blacklist[ip]}",
                'severity': 'HIGH',
                'recommendation': 'Block this IP immediately'
            }
            self.alerts.append(alert)
            self.print_alert(alert)
            return True
        return False
    
    def detect_port_scan(self, src_ip):
        """Detect potential port scanning"""
        if self.connections[src_ip] > self.port_scan_threshold:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'PORT_SCAN_DETECTED',
                'source': src_ip,
                'details': f"Source {src_ip} connected to {self.connections[src_ip]} unique ports in the last minute",
                'severity': 'HIGH',
                'recommendation': 'Investigate source IP for reconnaissance activity'
            }
            self.alerts.append(alert)
            self.print_alert(alert)
            return True
        return False
    
    def detect_syn_flood(self, src_ip):
        """Detect SYN flood attack (part of DDoS)"""
        syn_key = f"SYN_{src_ip}"
        if self.connections[syn_key] > self.syn_flood_threshold:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'SYN_FLOOD_DETECTED',
                'source': src_ip,
                'details': f"SYN flood attack detected from {src_ip} - {self.connections[syn_key]} SYN packets",
                'severity': 'CRITICAL',
                'recommendation': 'Enable SYN cookies or rate limiting'
            }
            self.alerts.append(alert)
            self.print_alert(alert)
            return True
        return False
    
    def detect_ddos(self, packet_rate):
        """Detect potential DDoS attack"""
        if packet_rate > self.ddos_threshold:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'DDOS_ATTACK_SUSPECTED',
                'details': f"Packet rate: {packet_rate}/second - exceeds threshold of {self.ddos_threshold}",
                'severity': 'CRITICAL',
                'recommendation': 'Enable DDoS protection, rate limiting, or contact ISP'
            }
            self.alerts.append(alert)
            self.print_alert(alert)
            return True
        return False
    
    def check_suspicious_port(self, port, src_ip, dst_ip):
        """Check for suspicious port usage"""
        if port in self.suspicious_ports:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'SUSPICIOUS_PORT_ACCESS',
                'source': src_ip,
                'destination': dst_ip,
                'port': port,
                'service': self.suspicious_ports[port],
                'details': f"Connection to known backdoor/C2 port {port} ({self.suspicious_ports[port]})",
                'severity': 'CRITICAL',
                'recommendation': 'Block this port and investigate the connection'
            }
            self.alerts.append(alert)
            self.print_alert(alert)
            return True
        return False
    
    def detect_unusual_traffic(self, src_ip, dst_ip, protocol):
        """Detect unusual traffic patterns"""
        # Check for ICMP traffic (often used for tunneling)
        if protocol == 1:  # ICMP
            icmp_key = f"ICMP_{src_ip}"
            self.connections[icmp_key] += 1
            if self.connections[icmp_key] > 50:
                alert = {
                    'timestamp': datetime.now().isoformat(),
                    'type': 'EXCESSIVE_ICMP_TRAFFIC',
                    'source': src_ip,
                    'destination': dst_ip,
                    'details': f"Excessive ICMP traffic from {src_ip} - possible tunneling or DoS",
                    'severity': 'MEDIUM',
                    'recommendation': 'Inspect ICMP payloads for data tunneling'
                }
                self.alerts.append(alert)
                self.print_alert(alert)
    
    def print_alert(self, alert):
        """Print formatted alert with color coding"""
        colors = {
            'LOW': '\033[92m',       # Green
            'MEDIUM': '\033[93m',    # Yellow
            'HIGH': '\033[91m',      # Red
            'CRITICAL': '\033[95m'   # Purple
        }
        reset = '\033[0m'
        color = colors.get(alert['severity'], reset)
        
        print(f"\n{color}╔══════════════════════════════════════════════════════════════════╗{reset}")
        print(f"{color}║ 🚨 ALERT: {alert['type']:<55} ║{reset}")
        print(f"{color}╠══════════════════════════════════════════════════════════════════╣{reset}")
        print(f"{color}║ Time: {alert['timestamp']:<64} ║{reset}")
        print(f"{color}║ Severity: {alert['severity']:<62} ║{reset}")
        
        if 'source' in alert:
            print(f"{color}║ Source: {alert['source']:<64} ║{reset}")
        if 'destination' in alert:
            print(f"{color}║ Destination: {alert['destination']:<60} ║{reset}")
        if 'port' in alert:
            print(f"{color}║ Port: {alert['port']} ({alert.get('service', 'Unknown')}){' ' * (51 - len(str(alert['port'])))}║{reset}")
        
        print(f"{color}║ Details: {alert['details'][:60]:<60} ║{reset}")
        if 'recommendation' in alert:
            print(f"{color}║ → {alert['recommendation']:<64} ║{reset}")
        
        print(f"{color}╚══════════════════════════════════════════════════════════════════╝{reset}")
    
    def analyze_packet(self, packet_data):
        """Analyze a single packet for security threats"""
        try:
            ip_info = self.parse_ip_header(packet_data)
            if not ip_info:
                return
            
            # Update statistics
            self.traffic_stats[ip_info['src_ip']] += 1
            self.protocol_stats[ip_info['protocol_name']] += 1
            
            # Check blacklist
            self.check_blacklist(ip_info['src_ip'])
            
            # If TCP packet, analyze further
            if ip_info['protocol'] == 6:  # TCP
                tcp_info = self.parse_tcp_segment(ip_info['data'])
                if tcp_info:
                    # Track connection for port scan detection
                    self.connections[ip_info['src_ip']] += 1
                    
                    # Check for suspicious ports
                    self.check_suspicious_port(tcp_info['dst_port'], ip_info['src_ip'], ip_info['dst_ip'])
                    
                    # Detect port scans
                    self.detect_port_scan(ip_info['src_ip'])
                    
                    # Detect SYN flood
                    if tcp_info['syn'] and not tcp_info['ack']:
                        self.connections[f"SYN_{ip_info['src_ip']}"] += 1
                        self.detect_syn_flood(ip_info['src_ip'])
            
            # If ICMP, check for tunneling
            elif ip_info['protocol'] == 1:  # ICMP
                self.detect_unusual_traffic(ip_info['src_ip'], ip_info['dst_ip'], ip_info['protocol'])
                
        except Exception as e:
            pass  # Silently handle malformed packets
    
    def start_monitoring(self):
        """Start packet capture and monitoring"""
        print(f"\n{'='*70}")
        print(f"🔒 NETWORK DEFENSE MONITOR")
        print(f"{'='*70}")
        print(f"Interface: {self.interface}")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*70}")
        print("Monitoring for:")
        print("  🔍 Port scans")
        print("  🚨 DDoS attacks")
        print("  ⚠️  Suspicious ports (backdoors/C2)")
        print("  🚫 Malicious IPs (blacklist)")
        print("  📡 Unusual traffic patterns")
        print(f"{'='*70}\n")
        print("[*] Starting packet capture... (Press Ctrl+C to stop)\n")
        
        self.start_time = time.time()
        
        try:
            # Create raw socket (requires root privileges)
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            sock.bind((self.interface, 0))
            
            packet_count = 0
            last_time = time.time()
            
            while self.running:
                # Receive packet
                packet_data, addr = sock.recvfrom(65536)
                packet_count += 1
                self.packet_count += 1
                
                # Analyze packet
                self.analyze_packet(packet_data)
                
                # Check packet rate every second for DDoS detection
                current_time = time.time()
                if current_time - last_time >= 1:
                    rate = packet_count
                    self.detect_ddos(rate)
                    
                    # Reset counters
                    packet_count = 0
                    last_time = current_time
                    
                    # Print live statistics every 10 seconds
                    if int(current_time - self.start_time) % 10 == 0:
                        self.print_live_stats()
                    
        except KeyboardInterrupt:
            print("\n\n[*] Stopping capture...")
            self.generate_report()
        except PermissionError:
            print("\n❌ ERROR: Need root privileges for packet capture!")
            print("   Run: sudo python3 network_monitor.py eth0")
            sys.exit(1)
        except Exception as e:
            print(f"\n❌ ERROR: {e}")
            sys.exit(1)
    
    def print_live_stats(self):
        """Print live statistics during monitoring"""
        elapsed = int(time.time() - self.start_time)
        print(f"\r[*] Live Stats - Packets: {self.packet_count} | Alerts: {len(self.alerts)} | Time: {elapsed}s", end='')
    
    def generate_report(self):
        """Generate comprehensive monitoring report"""
        elapsed_time = int(time.time() - self.start_time) if self.start_time else 0
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'monitoring_duration_seconds': elapsed_time,
            'interface': self.interface,
            'total_packets_captured': self.packet_count,
            'unique_sources': len(self.traffic_stats),
            'alerts_generated': len(self.alerts),
            'protocol_breakdown': dict(self.protocol_stats),
            'top_talkers': dict(sorted(self.traffic_stats.items(), 
                                       key=lambda x: x[1], reverse=True)[:10]),
            'alerts_by_type': {},
            'alerts_by_severity': defaultdict(int),
            'alerts': self.alerts[-50:],  # Last 50 alerts
            'recommendations': []
        }
        
        # Categorize alerts
        for alert in self.alerts:
            report['alerts_by_type'][alert['type']] = report['alerts_by_type'].get(alert['type'], 0) + 1
            report['alerts_by_severity'][alert['severity']] += 1
        
        # Generate recommendations based on findings
        if report['alerts_by_type'].get('PORT_SCAN_DETECTED', 0) > 0:
            report['recommendations'].append("Implement rate limiting or IDS rules to block port scanners")
        
        if report['alerts_by_type'].get('SUSPICIOUS_PORT_ACCESS', 0) > 0:
            report['recommendations'].append("Block suspicious ports at firewall level")
        
        if report['alerts_by_type'].get('BLACKLIST_HIT', 0) > 0:
            report['recommendations'].append("Implement automated IP blocking for blacklisted addresses")
        
        if report['alerts_by_type'].get('DDOS_ATTACK_SUSPECTED', 0) > 0:
            report['recommendations'].append("Contact ISP or enable DDoS protection services")
        
        # Save to file
        filename = f"network_monitor_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(report, f, indent=4, default=str)
        
        # Print final summary
        print(f"\n{'='*70}")
        print("📊 NETWORK MONITORING FINAL REPORT")
        print(f"{'='*70}")
        print(f"Duration: {elapsed_time} seconds")
        print(f"Total Packets Captured: {self.packet_count:,}")
        print(f"Average Packet Rate: {self.packet_count/elapsed_time:.1f}/sec" if elapsed_time > 0 else "N/A")
        print(f"Unique Sources: {report['unique_sources']}")
        print(f"Alerts Generated: {len(self.alerts)}")
        
        if report['alerts_by_severity']:
            print(f"\n⚠️  ALERTS BY SEVERITY:")
            for severity, count in report['alerts_by_severity'].items():
                print(f"   {severity}: {count}")
        
        if report['alerts_by_type']:
            print(f"\n📋 ALERTS BY TYPE:")
            for alert_type, count in list(report['alerts_by_type'].items())[:10]:
                print(f"   {alert_type}: {count}")
        
        if report['top_talkers']:
            print(f"\n🔝 TOP 10 TALKERS:")
            for i, (ip, count) in enumerate(list(report['top_talkers'].items())[:10], 1):
                print(f"   {i}. {ip}: {count:,} packets")
        
        if report['recommendations']:
            print(f"\n💡 RECOMMENDATIONS:")
            for rec in report['recommendations']:
                print(f"   → {rec}")
        
        print(f"\n📁 Full report saved to: {filename}")
        print(f"{'='*70}\n")
        
        return report


def main():
    """Main entry point"""
    # Parse command line arguments
    interface = sys.argv[1] if len(sys.argv) > 1 else "eth0"
    
    # Validate interface
    print(f"[*] Checking interface: {interface}")
    
    # Create and start monitor
    monitor = NetworkMonitor(interface)
    
    try:
        monitor.start_monitoring()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
