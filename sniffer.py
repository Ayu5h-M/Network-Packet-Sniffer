import tkinter as tk
from tkinter import ttk
from scapy.all import *
import threading
from collections import defaultdict

sniffing = False
ip_count = defaultdict(int)

def packet_callback(packet):
    if packet.haslayer(IP):
        ip = packet[IP]
        src = ip.src
        dst = ip.dst

        proto = ""
        info = ""
        tag = "normal"

        # 🔹 TCP
        if packet.haslayer(TCP):
            proto = "TCP"
            tcp = packet[TCP]
            info = f"{tcp.sport} → {tcp.dport}"

            # 🚨 Dangerous ports
            if tcp.dport == 23 or tcp.dport == 21:
                info += " [ALERT]"
                tag = "danger"

        # 🔹 UDP
        elif packet.haslayer(UDP):
            proto = "UDP"
            udp = packet[UDP]
            info = f"{udp.sport} → {udp.dport}"

        # 🔹 ICMP
        elif packet.haslayer(ICMP):
            proto = "ICMP"
            info = "Ping"

        # 🚨 High traffic detection
        ip_count[src] += 1
        if ip_count[src] > 10 and tag != "danger":
            tag = "warning"

        # 🔥 Insert into GUI with color
        tree.insert("", "end", values=(src, dst, proto, info), tags=(tag,))


def sniff_packets():
    global sniffing
    sniffing = True
    sniff(prn=packet_callback, store=False, stop_filter=lambda x: not sniffing)


def start_sniffing():
    threading.Thread(target=sniff_packets, daemon=True).start()


def stop_sniffing():
    global sniffing
    sniffing = False


# GUI
root = tk.Tk()
root.title("Packet Sniffer Dashboard")
root.geometry("900x500")

columns = ("Source IP", "Destination IP", "Protocol", "Info")
tree = ttk.Treeview(root, columns=columns, show="headings")

for col in columns:
    tree.heading(col, text=col)

# 🔥 Color tags
tree.tag_configure("danger", background="red")
tree.tag_configure("warning", background="yellow")
tree.tag_configure("normal", background="white")

tree.pack(fill=tk.BOTH, expand=True)

# Buttons
frame = tk.Frame(root)
frame.pack()

tk.Button(frame, text="Start", command=start_sniffing).pack(side=tk.LEFT, padx=10)
tk.Button(frame, text="Stop", command=stop_sniffing).pack(side=tk.LEFT, padx=10)

root.mainloop()