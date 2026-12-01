from logging import exception

# from aiohttp.helpers import should_remove_content_length
from scapy.all import *
from scapy.layers.dns import DNS
from scapy.layers.inet import TCP, IP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
import Scanner
import capture



#Time Information
import time as tm
def Time(packet):
    packet_time = tm.strftime("%H:%M:%S", tm.localtime(packet.time))
    return packet_time



def Tcp_Protocol(s_port, d_port):
    port_number = [20, 21, 22, 23, 25, 26, 53, 70, 79, 80, 88, 110, 119, 135, 143,
                   179, 389, 443, 445, 465, 5060, 5061, 514, 554, 563, 587, 636,
                   990, 993, 995, 1720, 1883, 5222, 6346, 6347, 6667, 8080,69,
                   161, 162, 123, 514, 5683, 137, 138, 139, 520,7, 27015, 5353, 1900,
                   500, 1701, 4789, 1194, 2152, 2123, 51820]
    port_no=0
    if s_port in port_number:
        port_no= s_port
    elif d_port in port_number:
        port_no= d_port
    else:
        port_no=0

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
        8080: "HTTP Alternate",1900:"SSDP"
    }

    return port_dict.get(port_no, 'Unknown')

def Udp_protocol(s_port,d_port):

    port_number=[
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

    port_dict = {
        69: "TFTP", 514: "Syslog", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
        7: "Echo Protocol", 27015: "Steam Game Networking", 1194: "OpenVPN",
        51820: "WireGuard", 4789: "VXLAN", 2152: "GTP", 2123: "GTP", 53: "DNS",
        161: "SNMP", 162: "SNMP", 123: "NTP", 5683: "COAP", 5353: "mDNS",
        1900: "SSDP", 500: "ISAKMP", 1701: "L2TP", 520: "RIP", 67: "DHCP",
        68: "DHCP", 443: "QUIC", 80: "Google Services"
    }
    return port_dict.get(port_no, 'Unknown')



# def Raw_Data(packet):
#     if packet.haslayer(Raw):
#         raw_data = packet[Raw].load
#         return  f"RAW Data:\n{raw_data.decode(errors='ignore')}"  # Decode raw bytes safely
#     else:
#         return "No RAW Data in this packet."



def   Tcp_Raw(packet):

    if packet.haslayer(IP):
        src_IP =capture.Source_ip(packet)
        dst_IP =capture.Destination_ip(packet)
        TTL = packet[IP].ttl
    elif packet.haslayer(IPv6):
        src_IP = packet[IPv6].src
        dst_IP = packet[IPv6].dst
        TTL =  packet[IPv6].hlim

    src_port = packet[TCP].sport
    dst_port = packet[TCP].dport
    Protocol="TCP"

    flag =capture.tcp_flag_mapper(packet)
    Window_size = packet[TCP].window
    Checksum = packet[TCP].chksum
    Total_length = len(packet)
    Options = capture.Tcp_option(packet)
    No = next(capture.counter)
    time = Time(packet)
    Service = Tcp_Protocol(src_port, dst_port)
    Report=Scanner.Scan(packet)
    Raw_data = bytes(packet)
    if Service=="Unknown":
        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL: {TTL} | {src_port} ----> {dst_port} | {flag} | Window Size: {Window_size}  |  {Options}"
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)


    else :

        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL: {TTL} |  Service : {Service}  | {src_port} ----> {dst_port} | {flag} | Window Size: {Window_size}  |  {Options}"
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)



def Udp_Raw(packet):
    Src_port = packet[UDP].sport
    Dst_port = packet[UDP].dport
    if packet.haslayer(IP):
        src_IP = capture.Source_ip(packet)
        dst_IP =capture.Destination_ip(packet)
        TTL = packet[IP].ttl
    elif packet.haslayer(IPv6):
        src_IP = packet[IPv6].src
        dst_IP = packet[IPv6].dst
        TTL = packet[IPv6].hlim



    Total_length = len(packet)
    Checksum = packet[UDP].chksum
    Protocol="UDP"
    Service=Udp_protocol(Src_port, Dst_port)
    No = next(capture.counter)
    time = Time(packet)
    Report = Scanner.Scan(packet)
    Raw_data= bytes(packet)
    if Service=="Unknown":
        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL: {TTL} |{Src_port} ----> {Dst_port}  "
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)

    else:
        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL: {TTL} | Service : {Service} | {Src_port} ----> {Dst_port}  "
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)

def Mac_Raw(packet):
    src_mac=packet[Ether].src
    dst_mac = packet[Ether].dst
    Total_length    = len(packet)
    type = packet[Ether].type
    hex_of_type = hex(type)
    Protocol = capture.macadress_protocol(type)
    time = Time(packet)
    Report = Scanner.Scan(packet)
    # if not packet.haslayer(Raw):
    #     Raw_data=""
    # else:
    Raw_data = bytes(packet)
    if Protocol != "Unknown" :
        No = next(capture.counter)
        colour = Scanner.color(packet, No)
        Information = f"⚡ Type :{hex_of_type}"
        capture.app.insert(No, time, src_mac, dst_mac, Protocol, "---", Total_length, Information, colour, Raw_data,Report)

    else:

        No = next(capture.counter)
        Information = f"⚡ Type :{hex_of_type}"
        colour = Scanner.color(packet, No)
        capture.app.insert(No, time, src_mac, dst_mac, "Unknown", "---", Total_length, Information, colour, Raw_data,Report)





def network_layer(packet):
    if packet.haslayer(IP):
        src_IP = packet[IP].src
        dst_IP = packet[IP].dst
        TTL = packet[IP].ttl
        Checksum=packet[IP].chksum
        protocol_num = packet[IP].proto

    elif packet.haslayer(IPv6):
        src_IP = packet[IPv6].src
        dst_IP = packet[IPv6].dst
        TTL = packet[IPv6].hlim
        Checksum = packet[IP].chksum
        protocol_num = packet[IPv6].proto

    Total_length=len(packet)
    Protocol =capture.Network_protocol(protocol_num)
    Report = Scanner.Scan(packet)
    Raw_data= bytes(packet)
    if packet.haslayer(ICMP):
        if packet.haslayer(IP):
            capture.ICMP_v4(packet)

        elif packet.haslayer(IPv6):
            capture.ICMP_v6(packet)


    elif not packet.haslayer(ICMP) and Protocol != "Unknown" :
        No = next(capture.counter)
        time = Time(packet)
        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL :{TTL} "
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)

    else :

        time = Time(packet)
        No = next(capture.counter)
        colour = Scanner.color(packet, No)
        Information = f" ⚡ TTL :{TTL} "
        capture.app.insert(No, time, src_IP, dst_IP, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)


def Raw_packet_distribution(packet):
    try:
        if packet.haslayer(Raw):  # Check for application layer data (payload)
            if packet.haslayer(DNS):
                capture.dns(packet," ⚡")
                return
                # Check for UDP
            elif packet.haslayer(UDP):
                Udp_Raw(packet)

            # Check for TCP
            elif packet.haslayer(TCP):
                Tcp_Raw(packet)

            # If it's not TCP/UDP, but it's still an IP or IPv6 packet
            elif (IP in packet or IPv6 in packet) and not (TCP in packet or UDP in packet):
                network_layer(packet)

            # If it's not an IP/IPv6 packet, but still Ethernet frame
            elif packet.haslayer(Ether):
                Mac_Raw(packet)



    except Exception as e:

        time = Time(packet)
        No = next(capture.counter)
        colour = Scanner.color(packet, No)
        Total_length = len(packet)
        if packet.haslayer(IP):
            Src = capture.Source_ip(packet)
            Dst =capture.Destination_ip(packet)
            Checksum = packet[IP].chksum
            protocol_num = packet[IP].proto
            Protocol = capture.Network_protocol(protocol_num)
            ttl = packet[IP].ttl
        elif packet.haslayer(IPv6):
            Src = packet[IPv6].src
            Dst = packet[IPv6].dst
            ttl = packet[IPv6].hlim
            Checksum = ""
            protocol_num = packet[IPv6].nh
            Protocol = capture.Network_protocol(protocol_num)
        elif packet.haslayer(Ether):
            Src = packet[Ether].src
            Dst = packet[Ether].dst
            type = packet[Ether].type
            Checksum = ""
            Protocol = capture.macadress_protocol(type)
            ttl = ""
        Information = f"TTL : {ttl} ,Error Message: RAW Packet Error :{e}"
        Report = Scanner.Scan(packet)
        Raw_data = bytes(packet)
        capture.app.insert(No, time, Src, Dst, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)

# def Packet_distribution(packet):
#
#    try:
#       if not packet.haslayer(Raw):
#           capture.Raw_less_distribution(packet)
#       elif packet.haslayer(Raw):
#           Raw_packet_distribution(packet)
#       else:
#           No = next(capture.counter)
#           time = capture.Time(packet)
#           print("Any other packet Found")
#           print(f"{No}) Time :{time} {packet.summary()}")
#
#    except Exception as e :
#        No = next(capture.counter)
#        time = capture.Time(packet)
#        print(f"Distribution Error : {e}")
#        print(f"{No}) Time :{time} {packet.summary()}")
#
# sniff(iface="Wi-Fi", prn=Packet_distribution)


