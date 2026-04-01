from scapy.all import *

def packet_callback(packet):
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

sniff(prn=packet_callback, store=False)