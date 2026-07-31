# from scapy.all import *
# from scapy.layers.inet import IP, TCP
#
# # Create a fake packet with malicious content in the payload
# malicious_payload = b"This is a test with the keyword malware inside."
#
# packet = IP(dst="192.168.0.100") / TCP(dport=80, sport=12345) / Raw(load=malicious_payload)
#
# for i in range(0,10000000000):
# # Send it (optional)
#   print(i)
#   send(packet)


# Save it to test with your YARA scanner
# with open("malicious_packet.bin", "wb") as f:
#     f.write(bytes(packet))

from scapy.all import *
from scapy.layers.inet import IP, TCP
import time

# Read a file and split into chunks

with open("mal.ps1", "rb") as f:
     data = f.read()

chunk_size = 100  # bytes per packet
chunks = [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]

for i in range(0,1):
  print(i)
  for index, chunk in enumerate(chunks):
    pkt = IP(dst="192.168.1.34") / TCP(dport=80, sport=12345, flags="PA", seq=index * chunk_size) / Raw(load=chunk)
    send(pkt)
    print(f"Sent packet {index + 1} with {len(chunk)} bytes")
    time.sleep(0.1)  # slight delay to avoid flooding
