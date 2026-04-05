import tkinter as tk
from tkinter import ttk
from scapy.all import *
import threading
from collections import defaultdict
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import time

sniffing = False
ip_count = defaultdict(int)
packet_list = []
timestamps = []

# ---------------- PACKET CALLBACK ----------------
def packet_callback(packet):
    if packet.haslayer(IP):
        packet_list.append(packet)
        timestamps.append(time.time())

        ip = packet[IP]
        src = ip.src
        dst = ip.dst

        proto = ""
        info = ""
        tag = "normal"

        if packet.haslayer(TCP):
            proto = "TCP"
            tcp = packet[TCP]
            info = f"{tcp.sport} → {tcp.dport}"

            if tcp.dport in [21, 23]:
                tag = "danger"

        elif packet.haslayer(UDP):
            proto = "UDP"
            udp = packet[UDP]
            info = f"{udp.sport} → {udp.dport}"

        elif packet.haslayer(ICMP):
            proto = "ICMP"
            info = "Ping"

        ip_count[src] += 1
        if ip_count[src] > 10 and tag != "danger":
            tag = "warning"

        index = len(packet_list) - 1

        tree.insert("", "end",
                    values=(src, dst, proto, info),
                    tags=(tag,),
                    iid=str(index))


# ---------------- SNIFF CONTROL ----------------
def sniff_packets():
    global sniffing
    sniffing = True
    sniff(prn=packet_callback, store=False,
          stop_filter=lambda x: not sniffing)

def start_sniffing():
    threading.Thread(target=sniff_packets, daemon=True).start()

def stop_sniffing():
    global sniffing
    sniffing = False


# ---------------- PACKET DETAILS ----------------
def show_packet_details(event):
    selected_item = tree.focus()
    if not selected_item:
        return

    packet = packet_list[int(selected_item)]

    win = tk.Toplevel(root)
    win.title("Packet Details")
    text = tk.Text(win)
    text.pack(fill=tk.BOTH, expand=True)

    text.insert(tk.END, packet.show(dump=True))


# ---------------- FILTER FUNCTION ----------------
def apply_filter():
    keyword = filter_entry.get().lower()

    for item in tree.get_children():
        tree.delete(item)

    for i, packet in enumerate(packet_list):
        if packet.haslayer(IP):
            ip = packet[IP]
            src = ip.src
            dst = ip.dst

            proto = ""
            if packet.haslayer(TCP):
                proto = "TCP"
            elif packet.haslayer(UDP):
                proto = "UDP"
            elif packet.haslayer(ICMP):
                proto = "ICMP"

            if (keyword in src.lower() or
                keyword in dst.lower() or
                keyword in proto.lower()):

                tree.insert("", "end",
                            values=(src, dst, proto, ""),
                            iid=str(i))


# ---------------- GRAPH UPDATE ----------------
def update_graph():
    while True:
        if len(timestamps) > 0:
            now = time.time()
            last_10_sec = [t for t in timestamps if now - t < 10]

            ax.clear()
            ax.plot(range(len(last_10_sec)), last_10_sec)
            ax.set_title("Packets in Last 10 Seconds")

            canvas.draw()

        time.sleep(2)


# ---------------- GUI ----------------
root = tk.Tk()
root.title("Advanced Packet Sniffer Dashboard")
root.geometry("1000x700")

# TABLE
columns = ("Source IP", "Destination IP", "Protocol", "Info")
tree = ttk.Treeview(root, columns=columns, show="headings")

for col in columns:
    tree.heading(col, text=col)

tree.tag_configure("danger", background="red")
tree.tag_configure("warning", background="yellow")
tree.tag_configure("normal", background="white")

tree.pack(fill=tk.BOTH, expand=True)

tree.bind("<Double-1>", show_packet_details)

# FILTER BAR
filter_frame = tk.Frame(root)
filter_frame.pack()

tk.Label(filter_frame, text="Filter: ").pack(side=tk.LEFT)
filter_entry = tk.Entry(filter_frame)
filter_entry.pack(side=tk.LEFT)

tk.Button(filter_frame, text="Apply Filter", command=apply_filter).pack(side=tk.LEFT)

# BUTTONS
btn_frame = tk.Frame(root)
btn_frame.pack()

tk.Button(btn_frame, text="Start", command=start_sniffing).pack(side=tk.LEFT, padx=10)
tk.Button(btn_frame, text="Stop", command=stop_sniffing).pack(side=tk.LEFT, padx=10)

# GRAPH
fig, ax = plt.subplots()
canvas = FigureCanvasTkAgg(fig, master=root)
canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

threading.Thread(target=update_graph, daemon=True).start()

root.mainloop()