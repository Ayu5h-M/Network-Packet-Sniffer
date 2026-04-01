from scapy.all import *
from collections import defaultdict

# store captured packets
captured_packets = []

# store count of packets per IP
ip_count = defaultdict(int)

def packet_callback(packet):
    captured_packets.append(packet)

    if packet.haslayer(IP):
        ip = packet[IP]
        src_ip = ip.src

        print("\n--- Packet ---")
        print("Source IP:", src_ip)
        print("Destination IP:", ip.dst)

        # 🔹 Detection: count packets from each IP
        ip_count[src_ip] += 1
        if ip_count[src_ip] > 10:
            print(f"[⚠️ ALERT] High traffic from {src_ip} (Possible Attack)")

        # 🔹 TCP Analysis
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            print("Protocol: TCP")
            print("Source Port:", tcp.sport)
            print("Destination Port:", tcp.dport)

            # 🔹 Detect insecure ports
            if tcp.dport == 23:
                print("[⚠️ ALERT] Telnet traffic detected")
            elif tcp.dport == 21:
                print("[⚠️ ALERT] FTP traffic detected")

        # 🔹 UDP Analysis
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            print("Protocol: UDP")
            print("Source Port:", udp.sport)
            print("Destination Port:", udp.dport)

        # 🔹 ICMP (optional)
        elif packet.haslayer(ICMP):
            print("Protocol: ICMP")


# 🔹 User input for filter
filter_type = input("Enter filter (tcp/udp/icmp/port 80) [default=tcp]: ")
if filter_type == "":
    filter_type = "tcp"

print("\nCapturing packets... Press Ctrl+C to stop\n")

# 🔹 Start sniffing
sniff(filter=filter_type, prn=packet_callback, count=50)

# 🔹 Save packets to file
wrpcap("capture.pcap", captured_packets)

print("\n✅ Packets saved to capture.pcap")