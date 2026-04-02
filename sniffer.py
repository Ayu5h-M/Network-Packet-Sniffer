from scapy.all import *
from scapy.layers.http import HTTPRequest
from collections import defaultdict

captured_packets = []
ip_count = defaultdict(int)

def packet_callback(packet):
    captured_packets.append(packet)

    if packet.haslayer(IP):
        ip = packet[IP]
        src_ip = ip.src

        print("\n--- Packet ---")
        print("Source IP:", src_ip)
        print("Destination IP:", ip.dst)

        # 🔹 Detection
        ip_count[src_ip] += 1
        if ip_count[src_ip] > 10:
            print(f"[⚠️ ALERT] High traffic from {src_ip}")

        # 🔹 TCP
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            print("Protocol: TCP")
            print("Source Port:", tcp.sport)
            print("Destination Port:", tcp.dport)

            if tcp.dport == 23:
                print("[⚠️ ALERT] Telnet detected")
            elif tcp.dport == 21:
                print("[⚠️ ALERT] FTP detected")

        # 🔹 UDP
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            print("Protocol: UDP")
            print("Source Port:", udp.sport)
            print("Destination Port:", udp.dport)

        # 🔹 ICMP
        elif packet.haslayer(ICMP):
            print("Protocol: ICMP")

        # 🌐 HTTP + POST DATA SNIFFING
        if packet.haslayer(HTTPRequest):
            http_layer = packet[HTTPRequest]

            try:
                host = http_layer.Host.decode() if http_layer.Host else ""
                path = http_layer.Path.decode() if http_layer.Path else ""
                method = http_layer.Method.decode() if http_layer.Method else ""

                print("\n🌐 HTTP Request")
                print("Method:", method)
                print("Host:", host)
                print("Path:", path)

                # 🔥 POST Data Detection
                if method == "POST":
                    print("\n[🔥 HTTP POST Request Detected]")

                    if packet.haslayer(Raw):
                        payload = packet[Raw].load
                        print("Payload:", payload)

            except:
                pass


# 🔹 User input
filter_type = input("Enter filter (default=tcp port 80): ")
if filter_type == "":
    filter_type = "tcp port 80"

print("\nCapturing packets...\n")

sniff(filter=filter_type, prn=packet_callback, count=50)

wrpcap("capture.pcap", captured_packets)

print("\n✅ Packets saved to capture.pcap")