import sys
from signal import signal

from scapy.layers.inet import TCP, UDP
from scapy.packet import Raw
import Detection2
import time


def Tcp_main_Prot(s_port, d_port):
    port_number = [20, 21, 22, 23, 25, 26, 53, 70, 79, 80, 88, 110, 119, 135, 143,
                   179, 389, 443, 445, 465, 5060, 5061, 514, 554, 563, 587, 636,
                   990, 993, 995, 1720, 1883, 5222, 6346, 6347, 6667, 8080, 69,
                   161, 162, 123, 514, 5683, 137, 138, 139, 520, 7, 27015, 5353, 1900,
                   500, 1701, 4789, 1194, 2152, 2123, 51820]
    port_no = 0
    if s_port in port_number:
        port_no = s_port
    elif d_port in port_number:
        port_no = d_port
    else:
        port_no = 0
    return port_no


def tcp_service(port_no):
    port_dict = {
        20: "FTP Data", 21: "FTP Control", 22: "SSH", 23: "Telnet",
        25: "SMTP", 26: "Mail Relay", 53: "DNS", 70: "Gopher",
        79: "Finger", 80: "HTTP", 88: "Kerberos", 110: "POP3",
        119: "NNTP", 135: "RPC", 143: "IMAP", 179: "B GP",
        389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
        5060: "SIP (Unencrypted)", 5061: "SIP (Encrypted)", 514: "Syslog", 554: "RTSP",
        563: "NNTPS", 587: "SMTP (Submission)", 636: "LDAPS", 990: "FTPS",
        993: "IMAPS", 995: "POP3S", 1720: "H.323", 1883: "MQTT",
        5222: "XMPP (Client)", 6346: "Gnutella", 6347: "Gnutella UDP", 6667: "IRC",
        8080: "HTTP Alternate", 1900: "SSDP"
    }
    return port_dict.get(port_no, 'Unknown')


def Udp_main_port(s_port, d_port):
    port_number = [
        69, 514, 137, 138, 139, 7, 27015, 1194, 51820, 4789, 2152, 2123,
        53, 161, 162, 123, 5683, 5353, 1900, 500, 1701, 520, 67, 68, 443, 80
    ]
    port_no = 0
    if s_port in port_number:
        port_no = s_port
    elif d_port in port_number:
        port_no = d_port
    else:
        port_no = 0
    return port_no


def Udp_service(port_no):
    port_dict = {
        69: "TFTP", 514: "Syslog", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
        7: "Echo Protocol", 27015: "Steam Game Networking", 1194: "OpenVPN",
        51820: "WireGuard", 4789: "VXLAN", 2152: "GTP", 2123: "GTP", 53: "DNS",
        161: "SNMP", 162: "SNMP", 123: "NTP", 5683: "COAP", 5353: "mDNS",
        1900: "SSDP", 500: "ISAKMP", 1701: "L2TP", 520: "RIP", 67: "DHCP",
        68: "DHCP", 443: "QUIC", 80: "Google Services"
    }
    return port_dict.get(port_no, 'Unknown')


ENCRYPTED_WHITELIST = {993, 995, 22, 465, 989, 990, 5061, 1194, 8443}
LEGIT_SIZES = set(range(50, 201)).union(set(range(1000, 1501)))
TRUSTED_PROTOCOLS = ("TLS", "SSH", "VPN", "WireGuard", "TLS Handshake", "WireGuard VPN", "OpenVPN")


def is_malicious_encrypted(result):
    if not result or not isinstance(result, dict):
        return 0
    if not result.get('encrypted', False):
        return 0

    try:
        di = result.get('deep_inspection', {})
        if not di:
            return 0

        port = di.get('port', -1)
        size = di.get('size', 0)
        entropy = di.get('entropy', 0)
        pattern_var = di.get('pattern_variation', 0)

        risk_score = 0
        risk_score += 20 if port not in ENCRYPTED_WHITELIST else 0
        risk_score += 30 if entropy >= 7.5 else 0
        risk_score += 30 if pattern_var >= 0.95 else 0
        risk_score += 20 if size not in LEGIT_SIZES else 0

        return min(risk_score, 95)

    except Exception as e:
        print(f"Risk analysis error: {e}")
        return 0


def send_packet(raw_packet):
    return Detection2.scan_packet_with_yara(raw_packet)


def _determine_color(result, No):
    # Only mark red on confirmed YARA / behavioral / threat_intel hits (not ML anomaly yet)
    if isinstance(result, dict) and (result.get('behavioral') or result.get('yara') or result.get('threat_intel')):
        return "red"
    elif No % 2 == 0:
        return "sky"
    else:
        return "blue"


def _build_report(packet, raw_packet, result):
    R = "Raw Packet" if packet.haslayer(Raw) else "Rawless Packet"

    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        port = Tcp_main_Prot(src_port, dst_port)
        service = tcp_service(port)
        if service != 'Unknown':
            output = [
                f"[Packet Scan Result - {time.strftime('%Y-%m-%d %H:%M:%S')}]",
                "\n===========================================\n"
                f"Type: {result['packet_type']}",
                f"Size: {len(raw_packet)} bytes",
                f"Packet Type : {R}",
                f"Port : {port} {service}"
            ]
        else:
            output = [
                f"[Packet Scan Result - {time.strftime('%Y-%m-%d %H:%M:%S')}]",
                "\n===========================================\n",
                f"Type: {result['packet_type']}",
                f"Size: {len(raw_packet)} bytes",
                f"\nPacket Type : {R}",
                f"Port : {src_port}"
            ]

    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        port = Udp_main_port(src_port, dst_port)
        service = Udp_service(port)
        if service != 'Unknown':
            output = [
                f"[Packet Scan Result - {time.strftime('%Y-%m-%d %H:%M:%S')}]",
                "\n===========================================\n",
                f"Type: {result['packet_type']}",
                f"Size: {len(raw_packet)} bytes",
                f"Packet Type : {R}"
                f"\nPort : {port} {service}"
            ]
        else:
            output = [
                f"[Packet Scan Result - {time.strftime('%Y-%m-%d %H:%M:%S')}]",
                "\n===========================================\n",
                f"Type: {result['packet_type']}",
                f"Size: {len(raw_packet)} bytes",
                f"Packet Type : {R}"
                f"\nPort : {src_port}"
            ]

    else:
        output = [
            f"[Packet Scan Result - {time.strftime('%Y-%m-%d %H:%M:%S')}]",
            "\n===========================================\n",
            f"Type: {result['packet_type']}",
            f"Size: {len(raw_packet)} bytes",
            f"Packet Type : {R}"
        ]

    if result['packet_type'] in ['IPv4', 'IPv6']:
        packet_meta = Detection2.packet_analyzer._parse_packet(raw_packet)
        output.append(f"Source: {packet_meta.get('src', 'Unknown')}")
        output.append(f"Destination: {packet_meta.get('dst', 'Unknown')}")
        output.append("\n============================================\n")
    elif result['packet_type'] == 'Ethernet':
        packet_meta = Detection2.packet_analyzer._parse_packet(raw_packet)
        output.append(f"Source MAC: {packet_meta.get('src_mac', 'Unknown')}")
        output.append(f"Dest MAC: {packet_meta.get('dst_mac', 'Unknown')}")
        output.append("\n============================================\n")

    detections = []
    if result['yara']:
        detections.append(f"YARA Rules: {', '.join(result['yara'])}")
    if result['encrypted']:
        detections.append("ENCRYPTED TRAFFIC")
    if result['behavioral']:
        detections.append(f"BEHAVIOR: {result['behavioral']}")
    if result['threat_intel']:
        detections.append(f"THREAT: {result['threat_intel']}")
    if result['anomaly']:
        detections.append(f"ANOMALY: {result['anomaly']}")

    if result['encrypted']:
        risk = is_malicious_encrypted(result)
        if risk >= 70:
            output.append(f"[⚠️] SUSPICIOUS PACKET DETECTED: ({risk}% risk)")
            output.append("\n==============================================\n")
            output.extend(detections)
            output.append("\n==============================================\n")
        else:
            output.append(f"[✅] Clean packet ({risk} % risk)")
            output.append("\n===========================================\n")
            output.extend(detections)
            output.append("\n============================================\n")

    elif detections:
        output.append("[🚨] MALICIOUS PACKET DETECTED:")
        output.append("\n================================================\n")
        output.extend(detections)
        output.append("\n================================================\n")

    else:
        output.append("[✅] Clean packet")
        output.append("\n=============================================\n")

    return "\n".join(output)


def Scan_and_Color(packet, No):
    """Scan a packet once and return both (report, colour)"""
    try:
        raw_packet = bytes(packet)
        result = send_packet(raw_packet)
        colour = _determine_color(result, No)
        report = _build_report(packet, raw_packet, result)
        return report, colour
    except Exception as e:
        fallback_color = "sky" if No % 2 == 0 else "blue"
        return f"Scanning error: {e}", fallback_color


def Scan(packet):
    try:
        raw_packet = bytes(packet)
        result = send_packet(raw_packet)
        return _build_report(packet, raw_packet, result)
    except Exception as e:
        return f"Scanning error: {e}"


def color(packet, No):
    raw_packet = bytes(packet)
    result = send_packet(raw_packet)
    return _determine_color(result, No)
