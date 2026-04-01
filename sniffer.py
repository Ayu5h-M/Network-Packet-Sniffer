from scapy.all import *

captured_packets = []

def packet_callback(packet):
    captured_packets.append(packet)   # save packet

    if packet.haslayer(IP):
        ip = packet[IP]

        print("\n--- Packet ---")
        print("Source IP:", ip.src)
        print("Destination IP:", ip.dst)

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            print("Protocol: TCP")
            print("Source Port:", tcp.sport)
            print("Destination Port:", tcp.dport)

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            print("Protocol: UDP")
            print("Source Port:", udp.sport)
            print("Destination Port:", udp.dport)

# user input filter
filter_type = input("Enter filter (default=tcp): ")
if filter_type == "":
    filter_type = "tcp"

print("Capturing packets...")

sniff(filter=filter_type, prn=packet_callback, count=20)

# save after capture
wrpcap("capture.pcap", captured_packets)

print("\nPackets saved to capture.pcap")