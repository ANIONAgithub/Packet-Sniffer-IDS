from scapy.all import *
from scapy.contrib.mpls import MPLS
from scapy.contrib.ospf import OSPF_Hdr
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6Unknown, ICMPv6ND_NS, \
    ICMPv6ND_NA
from scapy.layers.inet6 import ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6EchoRequest, ICMPv6EchoReply
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP, Dot1Q, LLC, STP
from scapy.layers.ppp import PPPoED
import time as tm
import gui1
import Raw_application
import Scanner

app =gui1.PacketViewer()


interface="Wi-Fi"
iface = conf.iface
ip_address = get_if_addr(iface)



#Time information

def packet_counter():
    count = 1
    while True:
        yield count
        count += 1

counter = packet_counter()


def Time(packet):
    packet_time = tm.strftime("%H:%M:%S", tm.localtime(packet.time))
    return packet_time


def Network_protocol(Protocol_no):


    protocol_map = {
        0: "HOPOPT", 1: "ICMP", 2: "IGMP", 3: "GGP", 4: "IP-in-IP",
        5: "ST", 6: "TCP", 7: "CBT", 8: "EGP", 9: "IGP",
        10: "BBN-RCC-MON", 11: "NVP-II", 12: "PUP", 13: "ARGUS", 14: "EMCON",
        15: "XNET", 16: "CHAOS", 17: "UDP", 18: "MUX", 19: "DCN-MEAS",
        20: "HMP", 21: "PRM", 22: "XNS-IDP", 23: "TRUNK-1", 24: "TRUNK-2",
        25: "LEAF-1", 26: "LEAF-2", 27: "RDP", 28: "IRTP", 29: "ISO-TP4",
        30: "NETBLT", 31: "MFE-NSP", 32: "MERIT-INP", 33: "DCCP", 34: "3PC",
        35: "IDPR", 36: "XTP", 37: "DDP", 38: "IDPR-CMTP", 39: "TP++",
        40: "IL", 41: "IPv6", 42: "SDRP", 43: "IPv6-Route", 44: "IPv6-Frag",
        45: "IDRP", 46: "RSVP", 47: "GRE", 48: "DSR", 49: "BNA",
        50: "ESP", 51: "AH", 52: "I-NLSP", 53: "SWIPE", 54: "NARP",
        55: "MOBILE", 56: "TLSP", 57: "SKIP", 58: "ICMPv6", 59: "IPv6-NoNxt",
        60: "IPv6-Opts", 61: "Any Host Internal Protocol", 62: "CFTP", 63: "Any Local Network",
        64: "SAT-EXPAK", 65: "KRYPTOLAN", 66: "RVD", 67: "IPPC", 68: "Any Distributed File System",
        69: "SAT-MON", 70: "VISA", 71: "IPCV", 72: "CPNX", 73: "CPHB",
        74: "WSN", 75: "PVP", 76: "BR-SAT-MON", 77: "SUN-ND", 78: "WB-MON",
        79: "WB-EXPAK", 80: "ISO-IP", 81: "VMTP", 82: "SECURE-VMTP", 83: "VINES",
        84: "TTP", 85: "NSFNET-IGP", 86: "DGP", 87: "TCF", 88: "EIGRP",
        89: "OSPF", 90: "Sprite-RPC", 91: "LARP", 92: "MTP", 93: "AX.25",
        94: "IPIP", 95: "MICP", 96: "SCC-SP", 97: "ETHERIP", 98: "ENCAP",
        99: "Any Private Encryption Scheme", 100: "GMTP", 101: "IFMP", 102: "PNNI",
        103: "PIM", 104: "ARIS", 105: "SCPS", 106: "QNX", 107: "A/N",
        108: "IPComp", 109: "SNP", 110: "Compaq-Peer", 111: "IPX-in-IP", 112: "VRRP",
        113: "PGM", 114: "Any 0-Hop Protocol", 115: "L2TP", 116: "DDX", 117: "IATP",
        118: "STP", 119: "SRP", 120: "UTI", 121: "SMP", 122: "SM",
        123: "PTP", 124: "ISIS", 125: "FIRE", 126: "CRTP", 127: "CRUDP",
        128: "SSCOPMCE", 129: "IPLT", 130: "SPS", 131: "PIPE", 132: "SCTP",
        133: "FC", 134: "RSVP-E2E-IGNORE", 135: "Mobility Header", 136: "UDPLite", 137: "MPLS-in-IP",
        138: "manet", 139: "HIP", 140: "Shim6", 141: "WESP", 142: "ROHC",
        143: "Ethernet", 144: "Unassigned", 253: "Experimental Use", 254: "Experimental Use", 255: "Reserved"
    }

    return protocol_map.get(Protocol_no, "Unknown")



def macadress_protocol(Ether_type ):
    protocols = {
        0x0800: "IPv4", 0x0806: "ARP", 0x0842: "WoL", 0x22EA: "SRP", 0x22F0: "AVTP", 0x22F3: "TRILL",
        0x6002: "DEC_MOP_RC", 0x6003: "DECnet_Phase_IV", 0x6004: "DEC_LAT", 0x8035: "RARP",
        0x809B: "AppleTalk", 0x80F3: "AARP", 0x8100: "VLAN", 0x8102: "SLPP", 0x8103: "VLACP",
        0x8137: "IPX", 0x8204: "QNX_Qnet", 0x86DD: "IPv6", 0x8808: "Ethernet_Flow_Control",
        0x8809: "Ethernet_Slow_Protocols", 0x8819: "CobraNet", 0x8847: "MPLS_Unicast", 0x8848: "MPLS_Multicast",
        0x8863: "PPPoE_Discovery", 0x8864: "PPPoE_Session", 0x887B: "HomePlug_1_0_MME", 0x888E: "EAPOL",
        0x8892: "PROFINET", 0x889A: "HyperSCSI", 0x88A2: "ATA_over_Ethernet", 0x88A4: "EtherCAT",
        0x88A8: "Service_VLAN", 0x88AB: "Ethernet_Powerlink", 0x88B8: "GOOSE", 0x88B9: "GSE", 0x88BA: "SV",
        0x88BF: "RoMON", 0x88CC: "LLDP", 0x88CD: "SERCOS_III", 0x88E1: "HomePlug_Green_PHY",
        0x88E3: "MRP", 0x88E5: "MACsec", 0x88E7: "PBB", 0x88F7: "PTP", 0x88F8: "NC-SI",
        0x88FB: "PRP", 0x8902: "CFM", 0x8906: "FCoE", 0x8914: "FCoE_Init", 0x8915: "RoCE",
        0x891D: "TTEthernet", 0x893A: "IEEE_1905_1", 0x892F: "Custom_Protocol"
    }
    return protocols.get(Ether_type, "Unknown")




#Tcp's all Flag understanding Format
def tcp_flag_mapper(packet):
    flags = packet[TCP].flags
    ack_number=packet[TCP].ack
    # Define a dictionary to map flag combinations
    if flags == 'S':
        return "SYN "
    elif flags == 'A':
        return f"ACK({ack_number}) "
    elif flags == 'F':
        return "FIN "
    elif flags == 'R':
        return "RST "
    elif flags == 'P':
        return "PSH "
    elif flags == 'U':
        return "URG "
    elif flags == 'E':
        return "ECE "
    elif flags == 'C':
        return "CWR "

        # For paired flags:
    elif flags == 'SA':
         return f"SYN, ACK({ack_number})"
    elif flags == 'FA':
         return f"FIN, ACK({ack_number})"
    elif flags == 'SF':
        return "SYN, FIN"
    elif flags == 'RS':
         return "RST, SYN"
    elif flags == 'PA':
        return f"PSH, ACK({ack_number})"
    elif flags == 'SR':
         return "SYN, RST"
    elif flags == 'FP':
          return "FIN, PSH"
    elif flags == 'AE':
        return f"ACK({ack_number}), ECE"
    elif flags == 'SC':
        return "SYN, CWR"
    elif flags == 'AF':
         return f"ACK({ack_number}), FIN"
    elif flags == 'AP':
        return f"ACK({ack_number}), PSH"
    elif flags == 'AR':
        return f"ACK({ack_number}), RST"
    elif flags == 'AU':
        return f"ACK({ack_number}), URG"
    elif flags == 'AC':
        return f"ACK({ack_number}), CWR"
    elif flags == 'FS':
        return "FIN, SYN"
    elif flags == 'FP':
        return "FIN, PSH"
    elif flags == 'FR':
        return "FIN, RST"
    elif flags == 'FU':
        return "FIN, URG"
    elif flags == 'FE':
        return "FIN, ECE"
    elif flags == 'FC':
        return "FIN, CWR"
    elif flags == 'PS':
        return "PSH, SYN"
    elif flags == 'PF':
        return "PSH, FIN"
    elif flags == 'PR':
        return "PSH, RST"
    elif flags == 'PU':
        return "PSH, URG"
    elif flags == 'PE':
        return "PSH, ECE"
    elif flags == 'PC':
        return "PSH, CWR"
    elif flags == 'RA':
        return "RST, ACK"
    elif flags == 'RF':
        return "RST, FIN"
    elif flags == 'RP':
        return "RST, PSH"
    elif flags == 'RU':
        return "RST, URG"
    elif flags == 'RE':
        return "RST, ECE"
    elif flags == 'RC':
        return "RST, CWR"
    elif flags == 'UA':
        return "URG, ACK"
    elif flags == 'US':
        return "URG, SYN"
    elif flags == 'UF':
         return "URG, FIN"
    elif flags == 'UP':
        return "URG, PSH"
    elif flags == 'UR':
         return "URG, RST"
    elif flags == 'UE':
        return "URG, ECE"
    elif flags == 'UC':
        return "URG, CWR"
    elif flags == 'EA':
        return "ECE, ACK"
    elif flags == 'ES':
        return "ECE, SYN"
    elif flags == 'EF':
        return "ECE, FIN"
    elif flags == 'EP':
        return "ECE, PSH"
    elif flags == 'ER':
        return "ECE, RST"
    elif flags == 'EU':
        return "ECE, URG"
    elif flags == 'EC':
        return "ECE, CWR"
    elif flags == 'CA':
        return "CWR, ACK"
    elif flags == 'CS':
        return "CWR, SYN"
    elif flags == 'CF':
        return "CWR, FIN"
    elif flags == 'CP':
        return "CWR, PSH"
    elif flags == 'CR':
        return "CWR, RST"
    elif flags == 'CU':
        return "CWR, URG"
    elif flags == 'CE':
        return "CWR, ECE"
    else:
        return "Unknown Flag Combination"

   # Shortened output with human-readable options
def Tcp_option(packet):
    option_list = packet[TCP].options
    if option_list:
        # Take the first option's code
        option_no = option_list[0][0]
        readable_options = {
            0: "EOL", 1: "NOP", 2: "MSS", 3: "Window Scale", 4: "SACK Permitted", 5: "SACK",
            6: "Echo (obs)", 7: "Echo Reply (obs)", 8: "Timestamp", 9: "Partial Order Permitted",
            10: "Partial Order Profile", 11: "CC", 12: "CC.NEW", 13: "CC.ECHO", 14: "Alt Checksum Req",
            15: "Alt Checksum Data", 19: "MD5 Signature", 20: "SCPS", 21: "SNACK", 22: "Record Boundaries",
            23: "Corruption", 24: "SNAP", 25: "Unassigned", 26: "TCP Compression", 27: "Quick-Start",
            28: "User Timeout", 29: "TCP-AO", 30: "MPTCP", 31: "TFO", 32: "Encryption", 34: "TFO Cookie Req",
            35: "TFO Cookie Reply"
        }
        return readable_options.get(option_no, "")
    else:
        return ""


# def color(No):
#     if No % 2 == 0:
#            return "sky"
#     else:
#            return "blue"

#

    #For V4 Source IP
def Source_ip(packet)  :
    Src_ip = packet[IP].src
    ip_address = get_if_addr("Wi-Fi")
    if ip_address == Src_ip:
      return f"{Src_ip}(own)"
    else:
      return Src_ip

#For V4 Destination IP
def Destination_ip(packet):
     Dst_ip = packet[IP].dst
     ip_address = get_if_addr("Wi-Fi")
     if ip_address == Dst_ip:
       return f"{Dst_ip}(own)"
     else:
       return Dst_ip

#Icmp Type for IPv4
def icmp_v4(packet):
    Type=packet[ICMP].type

    icmpv4_dict = {
        0: " Reply",3: "Destination Unreachable",4: "Source Quench (Deprecated)",5: "Redirect",8: " Request",9: "Router Advertisement",
        10: "Router Solicitation",11: "Time Exceeded",12: "Parameter Problem",13: "Timestamp Request",14: "Timestamp Reply",15: "Information Request (Obsolete)",
        16: "Information Reply (Obsolete)",17: "Address Mask Request (Obsolete)",18: "Address Mask Reply (Obsolete)",30: "Traceroute (Deprecated)",
    }
    return icmpv4_dict.get(Type,"Unknown ")

#Icmp v6 Type informaton
def ICMP_type_v6(packet):

    Type = packet[ICMP].type
    icmpv6_dict = {
        1: "Destination Unreachable",2: "Packet Too Big",3: "Time Exceeded",4: "Parameter Problem",128: "Echo Request",129: "Echo Reply",
        130: "Multicast Listener Query",131: "Multicast Listener Report",132: "Multicast Listener Done",133: "Router Solicitation",
        134: "Router Advertisement",135: "Neighbor Solicitation",136: "Neighbor Advertisement",137: "Redirect Message",138: "Router Renumbering",
        139: "ICMP Node Information Query",140: "ICMP Node Information Response",141: "Inverse Neighbor Discovery Solicitation",
        142: "Inverse Neighbor Discovery Advertisement",143: "Multicast Listener Discovery Report v2",
    }
    return icmpv6_dict.get(Type,"UNknown")



#All protocol function
def Tcp_v4(packet):
    time = Time(packet)
    Src_ip = Source_ip(packet)
    Dst_ip = Destination_ip(packet)
    Total_length = len(packet)
    TTL = packet[IP].ttl
    Checksum = packet[IP].chksum
    protocol_num = packet[IP].proto
    Protocol = Network_protocol(protocol_num)
    Src_port = packet[TCP].sport
    Dst_port = packet[TCP].dport
    Window_size = packet[TCP].window
    Options = Tcp_option(packet)
    flag = tcp_flag_mapper(packet)
    No = next(counter)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""

    Service =Raw_application.Tcp_Protocol(Src_port, Dst_port)
    if Service=="Unknown":
        Information =f"TTL: {TTL} |  {Src_port} ----> {Dst_port} | {flag} | Window Size: {Window_size} |   {Options}"
        app.insert(No,time,Src_ip,Dst_ip,Protocol,Checksum,Total_length,Information,colour,Raw_data,Report)
    else:
        Information = f"TTL: {TTL}  | Service : {Service} |  {Src_port} ----> {Dst_port} | {flag} | Window Size: {Window_size} |   {Options}"
        app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)

def UDP_v4(packet):
    time = Time(packet)
    Src_ip = Source_ip(packet)
    Dst_ip = Destination_ip(packet)
    Src_port = packet[UDP].sport
    Dst_port = packet[UDP].dport
    Total_length = len(packet)
    Checksum = packet[UDP].chksum
    protocol_num = packet[IP].proto
    Protocol = Network_protocol(protocol_num)
    ttl = packet[IP].ttl
    No = next(counter)
    colour = Scanner.color(packet, No)
    Service = Raw_application.Udp_protocol(Src_port, Dst_port)
    Report = Scanner.Scan(packet)
    Raw_data = ""

    if Service == "Unknown":
          Information = f" TTL: {ttl} |  {Src_port} ----> {Dst_port}  "
          Packet.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)
    else:
          Information = f" TTL: {ttl} | Service : {Service}  |  {Src_port} ----> {Dst_port}  "
          app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)



def ICMP_v4(packet):
    time = Time(packet)
    Src_ip = Source_ip(packet)
    Dst_ip = Destination_ip(packet)
    Protocol = "ICMP_V4"
    Checksum = packet[ICMP].chksum
    Sequence_Number = packet[ICMP].seq if packet[ICMP].haslayer(ICMP) else "N/A"
    TTL = packet[IP].ttl
    Total_length = len(packet)
    type = icmp_v4(packet)
    No = next(counter)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    Information=f" TTL :{TTL}  | Type : {type} | Sequence no: {Sequence_Number}"
    app.insert(No,time,Src_ip,Dst_ip,Protocol,Checksum,Total_length,Information,colour,Raw_data,Report)


def ospf_v4(packet):
    time = Time(packet)
    ospf_layer = packet.getlayer(OSPF_Hdr)
    ip_layer = packet.getlayer(IP)  # Access the IP layer

    Src_ip = ip_layer.src
    Dst_ip = ip_layer.dst
    Total_length=len(packet)
    msg_type = ospf_layer.type
    router_id = ospf_layer.routerID
    area_id = ospf_layer.areaID
    No = next(counter)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    Protocol = "OSPF"  # <-- Add this line
    Checksum = ip_layer.chksum
   # Information = f"Type : {type}  ||{ip_layer} | Router Id:{router_id} | Area_id :{area_id} | Message Type :{msg_type}  "
    Information = f"Type : {msg_type} | Router Id: {router_id} | Area_id: {area_id}"

    app.insert(No, time, Src_ip, Dst_ip,Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)



def dns(packet,Sign):

        if packet.haslayer(TCP):
            Src_port = packet[TCP].sport
            Dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            Src_port = packet[UDP].sport
            Dst_port = packet[UDP].dport
        else :
            Src_port = ""
            Dst_port = ""
        dns = packet[DNS]

        if dns.qr == 0 and packet.haslayer(DNSQR):  # DNS Query
            domain = dns[DNSQR].qname.decode(errors='ignore')
            qtype = dns[DNSQR].qtype
            type_map = {
                1: "IPv4 Address", 2: "Name Server", 5: "Canonical Name",
                6: "Start of Authority", 12: "Pointer Record", 13: "Host Information",
                15: "Mail Exchange", 16: "Text Record", 17: "Responsible Person",
                18: "AFS Database", 24: "Signature", 25: "Public Key",
                28: "IPv6 Address", 33: "Service Locator", 35: "Naming Authority Pointer",
                36: "Key Exchange", 37: "Certificate", 39: "Delegation Name",
                43: "Delegation Signer", 46: "DNSSEC Signature", 47: "Next Secure Record",
                48: "DNSSEC Key", 50: "Next Secure Record v3", 51: "NSEC3 Parameters",
                55: "Host Identity Protocol", 65: "HTTPS Binding Record", 99: "Sender Policy Framework",
                255: "All Records", 257: "Certification Authority Authorization"
            }

            qtype_name = type_map.get(qtype, f" {qtype}")


            Protocol = "DNS"
            Checksum = "---"
            Length = len(packet)
            No = next(counter)
            colour = Scanner.color(packet, No)
            time = Time(packet)
            Report = Scanner.Scan(packet)
            Raw_data= ""
            if packet.haslayer(IP):
               Src_ip = Source_ip(packet)
               Dst_ip = Destination_ip(packet)
               ttl = packet[IP].ttl
            elif packet.haslayer(IPv6) :
                Src_ip = packet[IPv6].src
                Dst_ip = packet[IPv6].dst
                ttl = packet[IPv6].hlim

            information = f" {Sign}TTL:{ttl} | Service : DNS | {Src_port} ----> {Dst_port} | DNS Query: {domain} | Type: {qtype_name}"
            app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Length, information, colour,Raw_data,Report)

        elif dns.qr == 1 and packet.haslayer(DNSRR):  # DNS Response
            domain = dns[DNSQR].qname.decode(errors='ignore') if packet.haslayer(DNSQR) else "Unknown"
            ip = dns[DNSRR].rdata

            Report = Scanner.Scan(packet)
            Raw_data = ""
            Protocol = "DNS"
            Checksum = "---"
            Length = len(packet)
            No = next(counter)
            time = Time(packet)
            if packet.haslayer(IP):
                Src_ip = Source_ip(packet)
                Dst_ip = Destination_ip(packet)
                ttl = packet[IP].ttl
            elif packet.haslayer(IPv6):
                Src_ip = packet[IPv6].src
                Dst_ip = packet[IPv6].dst
                ttl = packet[IPv6].hlim

            colour = Scanner.color(packet, No)
            information = f"⚡ TTL:{ttl} | Service : DNS | {Src_port} ----> {Dst_port} | DNS Response: {domain} → {ip}"

            app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Length, information, colour,Raw_data,Report)


def common_v4(packet):
    time = Time(packet)
    Src_ip = Source_ip(packet)
    Dst_ip = Destination_ip(packet)
    protocol_num = packet[IP].proto
    Protocol = Network_protocol(protocol_num)
    Total_length = len(packet)
    ttl = packet[IP].ttl
    Checksum = packet[IP].chksum
    No = next(counter)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data=""
    Information = f"TTL : {ttl}"
    app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)



#V6

def TCP_v6(packet):
    time = Time(packet)
    Src_ip = packet[IPv6].src
    Dst_ip = packet[IPv6].dst
    Total_length = len(packet)
    protocol_num = packet[IPv6].nh
    Protocol = Network_protocol(protocol_num)
    ttl = packet[IPv6].hlim
    Src_port = packet[TCP].sport
    Dst_port = packet[TCP].dport
    flag = tcp_flag_mapper(packet)
    Window_size = packet[TCP].window
    Checksum = packet[TCP].chksum
    Options = packet[TCP].options
    No = next(counter)
    colour = Scanner.color(packet, No)
    Service = Raw_application.Tcp_Protocol(Src_port, Dst_port)
    Report = Scanner.Scan(packet)
    Raw_data= ""

    if Service=="Unknown":
       Information = f" TTL: {ttl} | {Src_port} ----> {Dst_port} | {flag} | Window Size: {Window_size}  |  {Options}"
       app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)
    else :
        Information = f"TTL: {ttl} |Service : {Service}  |  {Src_port} ----> {Dst_port} | {flag} | Window Size: {Window_size}  |  {Options}"
        app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)

def UDP_v6(packet):
    time=Time(packet)
    Src_ip = packet[IPv6].src
    Dst_ip = packet[IPv6].dst
    Src_port = packet[UDP].sport
    Dst_port = packet[UDP].dport
    Total_length= len(packet)
    Checksum = packet[UDP].chksum
    protocol_num = packet[IPv6].nh
    Protocol = Network_protocol(protocol_num)
    ttl = packet[IPv6].hlim
    Service=Raw_application.Udp_protocol(Src_port, Dst_port)
    No = next(counter)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    if Service=="Unknown":
         Information = f" TTL: {ttl}  | {Src_port} ----> {Dst_port} "
         app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)
    else:
        Information = f" TTL: {ttl}  | Service : {Service} | {Src_port} ----> {Dst_port} "
        app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour,Raw_data,Report)


def ICMP_v6(packet):
    time = Time(packet)
    Src_ip = packet[IPv6].src
    Dst_ip = packet[IPv6].dst
    Protocol = "ICMPv6"

    # Initialize default values
    Checksum = 0
    Sequence_Number = "N/A"
    type_desc = "Unknown ICMPv6 type"

    # Handle different ICMPv6 types


def ICMP_v6(packet):
    try:
        time = Time(packet)
        Src_ip = packet[IPv6].src
        Dst_ip = packet[IPv6].dst
        Protocol = "ICMPv6"

        # Initialize default values
        type_desc = "Unknown ICMPv6"
        Checksum = 0
        Sequence_Number = "N/A"

        # Check for specific ICMPv6 message types
        if packet.haslayer(ICMPv6EchoRequest):
            icmp = packet[ICMPv6EchoRequest]
            type_desc = "Echo Request"
            Checksum = icmp.cksum
            Sequence_Number = icmp.seq
        elif packet.haslayer(ICMPv6EchoReply):
            icmp = packet[ICMPv6EchoReply]
            type_desc = "Echo Reply"
            Checksum = icmp.cksum
            Sequence_Number = icmp.seq
        elif packet.haslayer(ICMPv6ND_NS):
            icmp = packet[ICMPv6ND_NS]
            type_desc = "Neighbor Solicitation"
            Checksum = icmp.cksum
        elif packet.haslayer(ICMPv6ND_NA):
            icmp = packet[ICMPv6ND_NA]
            type_desc = "Neighbor Advertisement"
            Checksum = icmp.cksum
        # Add more ICMPv6 types as needed...
        else:
            # Fallback for other ICMPv6 types
            for layer in packet.layers():
                if "ICMPv6" in str(layer):
                    icmp = packet[layer]
                    type_desc = f"ICMPv6 type {icmp.type}"
                    Checksum = getattr(icmp, 'cksum', 0)
                    break

        ttl = packet[IPv6].hlim
        Total_length = len(packet)
        No = next(counter)
        colour = Scanner.color(packet, No)
        Report = Scanner.Scan(packet)
        Raw_data = bytes(packet) if packet.haslayer(Raw) else b""

        Information = f" TTL: {ttl} | Type: {type_desc} | Sequence no: {Sequence_Number}"

        app.insert(No, time, Src_ip, Dst_ip, Protocol, Checksum, Total_length, Information, colour, Raw_data, Report)

    except Exception as e:
        print(f"Error processing ICMPv6 packet: {e}")
        if 'app' in globals():
            app.insert(No, time, Src_ip, Dst_ip, "ICMPv6 Error", 0, 0, f"Error: {str(e)}", "red", b"",
                       "Packet processing error")

def common_v6(packet):
    time = Time(packet)
    Src_ip = packet[IPv6].src
    Dst_ip = packet[IPv6].dst
    protocol_num = packet[IPv6].nh
    Protocol = Network_protocol(protocol_num)
    ttl = packet[IPv6].hlim
    Total_length = len(packet)  # Get packet length
    No = next(counter)
    colour = Scanner.color(packet, No)
    Information = f"TTL : {ttl}"
    Report = Scanner.Scan(packet)
    Raw_data = ""
    app.insert(No, time, Src_ip, Dst_ip, Protocol, "", Total_length, Information, colour,Raw_data,Report)

def network_layer(packet):

    # ✅ First: Check if it's DNS, then handle it
    if packet.haslayer(DNS):
        if packet.haslayer(UDP) or packet.haslayer(TCP):
            dns(packet, "")  # or use "" if you don't want a symbol
            return  # prevent duplicate handling

    # ✅ Then handle all other layers
    if packet.haslayer(IP) and packet.haslayer(TCP):
        Tcp_v4(packet)

    elif packet.haslayer(IP) and packet.haslayer(UDP):
        UDP_v4(packet)

    elif packet.haslayer(IP) and packet.haslayer(ICMP):
        ICMP_v4(packet)

    elif packet.haslayer(IP):
        common_v4(packet)

    elif packet.haslayer(IPv6) and packet.haslayer(TCP):
        TCP_v6(packet)

    elif packet.haslayer(IPv6) and packet.haslayer(UDP):
        UDP_v6(packet)

    elif packet.haslayer(IPv6) and (
            packet.haslayer(ICMPv6EchoRequest) or
            packet.haslayer(ICMPv6EchoReply) or
            packet.haslayer(ICMPv6ND_NS) or
            packet.haslayer(ICMPv6ND_NA) or
            # Add other ICMPv6 types you want to handle
            any("ICMPv6" in str(layer) for layer in packet.layers())
    ):
        ICMP_v6(packet)

    elif packet.haslayer(IPv6):
        common_v6(packet)



#Mac Packet
def arp(pkt):

    if pkt.haslayer(ARP):
        if pkt[ARP].op == 1:  # Request
            No = next(counter)
            src_mac = pkt[ARP].hwsrc
            Protocol="ARP"
            Total_length=len(pkt)
            colour = Scanner.color(packet, No)
            dst_ip = pkt[ARP].pdst
            time = Time(pkt)
            Report = Scanner.Scan(packet)
            Raw_data = ""
            Information = f" ARP Request: Who has {dst_ip}? Tell {pkt[ARP].psrc}"
            app.insert(No, time, src_mac,dst_ip, Protocol,"", Total_length, Information, colour, Raw_data,Report)

        elif pkt[ARP].op == 2:  # Reply
            No = next(counter)
            src_mac = pkt[ARP].hwsrc
            dst_mac = pkt[ARP].hwdst
            Total_length = len(pkt)
            time = Time(pkt)
            Protocol="ARP"
            colour = Scanner.color(packet, No)
            Report = Scanner.Scan(packet)
            Raw_data= ""
            Information = f" ARP Reply: {pkt[ARP].psrc} is at {pkt[ARP].hwsrc}"
            app.insert(No, time, src_mac,dst_mac, Protocol, "", Total_length, Information, colour, Raw_data,Report)
        else:
            No = next(counter)
            src_mac = pkt[ARP].hwsrc
            dst_mac = pkt[ARP].hwdst
            Total_length = len(pkt)
            time = Time(pkt)
            Protocol = "ARP"
            colour = Scanner.color(packet, No)
            Report = Scanner.Scan(packet)
            Raw_data = ""
            Information = f"Unknown ARP operation: {pkt[ARP].op}"
            app.insert(No, time, src_mac, dst_mac, Protocol, "", Total_length, Information, colour, Raw_data,Report)

# Extract and display all VLAN (802.1Q) details from the packet in a single print statement.

def DOT1Q(packet):
    vlan_id = f" DOT1Q Packet: VLAN ID- {packet[Dot1Q].vlan}"
    priority = f" priority{packet[Dot1Q].prio}"
    ether_type = f"Type- {packet[Dot1Q].type}"
    Total_length=len(packet)
    No = next(counter)
    time = Time(packet)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    app.insert(No, time, vlan_id, priority, ether_type, "", Total_length, "", colour, Raw_data,Report)


#"""Extract and display all STP (Spanning Tree Protocol) details in a single structured line."""

def stp(packet):
        # Store extracted STP information in variables
        root_id =f"Stp Packet : Root Id - {packet[STP].rootid}"
        bridge_id =f"Bridge ID - {packet[STP].bridgeid}"
        path_cost = f"Path Cost - {packet[STP].pathcost}"
        port_id = f"Port ID - {packet[STP].portid}"
        msg_type = packet[STP].msgtype
        full_summary = packet[STP].summary()
        Total_length=len(packet)
        time=Time(packet)
        No = next(counter)
        Report = Scanner.Scan(packet)
        Raw_data= ""
        Information=f"Type - {msg_type} | Summary : {full_summary}"
        colour = Scanner.color(packet, No)
        app.insert(No, time, root_id,bridge_id, port_id, path_cost, Total_length, Information, colour, Raw_data,Report)

# """Extract and display LLC (Logical Link Control) details."""
def llc(packet):
    Add="LLC Packet :"
    dsap =f"DSAP - {packet[LLC].dsap}"
    ssap =f"SSAP - {packet[LLC].ssap}"
    Total_length=len(packet)
    control = packet[LLC].ctrl
    No = next(counter)
    time = Time(packet)
    Information = f"CONTROL - {control}"
    Report = Scanner.Scan(packet)
    Raw_data= ""
    colour = Scanner.color(packet, No)
    app.insert(No, time, Add, dsap, ssap,"", Total_length, Information, colour, Raw_data,Report)

def mpls(packet):
    """Extract and display MPLS packet details."""
    label = f"MPLS Packet : Lable-{packet[MPLS].label}"
    exp = f"EXP -{packet[MPLS].exp}"
    s_bit =f"S_Bit-{packet[MPLS].s}"
    ttl = packet[MPLS].ttl
    No = next(counter)
    Information = f"TTL : {ttl}"
    Total_length=len(packet)
    time = Time(packet)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    app.insert(No, time,label,exp,s_bit,"" ,Total_length, Information, colour, Raw_data,Report)


#"""Extract and display PPPoE Discovery packet details."""
def pppoed(packet):
    Add="ppoed Packet :"
    session_id = f" Session ID-{packet[PPPoED].sessionid}"
    code = f" Code-{packet[PPPoED].code}"
    Total_length = len(packet)
    No = next(counter)
    time = Time(packet)
    colour = Scanner.color(packet, No)
    Report = Scanner.Scan(packet)
    Raw_data= ""
    app.insert(No, time,Add, session_id,code, "", Total_length,"", colour, Raw_data,Report)



def common_mac(packet):
    time=Time(packet)

    src_mac = packet[Ether].src
    dst_mac = packet[Ether].dst
    Total_length = len(packet)
    type = packet[Ether].type
    Protocol = macadress_protocol(type)
    No = next(counter)
    colour = Scanner.color(packet, No)
    Information = f"Type : {type}"
    Report = Scanner.Scan(packet)
    Raw_data = ""
    app.insert(No, time, src_mac, dst_mac, Protocol, "", Total_length, Information, colour, Raw_data,Report)

def datalink_layer(packet):


        if Ether in packet:
        # Only process non-IP/IPv6 packets (ARP, VLAN, etc.)
            if ARP in packet:
               arp(packet)
            elif Dot1Q in packet:
                DOT1Q(packet)
            elif STP in packet:
                stp(packet)
            elif LLC in packet:
                llc(packet)
            elif MPLS in packet:
                mpls(packet)
            elif PPPoED in packet:
                pppoed(packet)
            else:
                common_mac(packet)


def Raw_less_distribution(packet):
    try:
        if packet.haslayer(IP) or packet.haslayer(IPv6):
            network_layer(packet)
        elif packet.haslayer(Ether):
            datalink_layer(packet)
    except Exception as e:
        time=Time(packet)
        No = next(counter)
        colour = Scanner.color(packet, No)
        Total_length=len(packet)
        if packet.haslayer(IP):
            Src = Source_ip(packet)
            Dst = Destination_ip(packet)
            Checksum = packet[IP].chksum
            protocol_num = packet[IP].proto
            Protocol = Network_protocol(protocol_num)
            ttl = packet[IP].ttl
        elif packet.haslayer(IPv6):
            Src = packet[IPv6].src
            Dst = packet[IPv6].dst
            ttl = packet[IPv6].hlim
            Checksum = ""
            protocol_num = packet[IPv6].nh
            Protocol = Network_protocol(protocol_num)
        elif packet.haslayer(Ether):
            Src = packet[Ether].src
            Dst = packet[Ether].dst
            type = packet[Ether].type
            Checksum=""
            Protocol = macadress_protocol(type)
            ttl=""
        Report = Scanner.Scan(packet)
        Raw_data= ""
        print(packet.summary)
        print()
        print(e)
        print()
        Information = f"TTL : {ttl} ,Error Message: RAW less Packet Error :{e}"
        app.insert(No, time, Src, Dst, Protocol, Checksum, Total_length, Information, colour, Raw_data,Report)

#app.root.after(5000, app.root.destroy)

app.run()

