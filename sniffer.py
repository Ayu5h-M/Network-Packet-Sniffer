import tkinter as tk
from tkinter import ttk, filedialog
from scapy.all import *
import threading
from collections import defaultdict
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import time
import os

# ---------------- GLOBALS ----------------
sniffing = False
ip_count = defaultdict(int)
packet_list = []
timestamps = []
tcp_streams = {}

os.makedirs("extracted", exist_ok=True)

# ---------------- OS DETECTION (IMPROVED) ----------------
def detect_os(packet):
    if packet.haslayer(IP):
        ttl = packet[IP].ttl

        window = None
        if packet.haslayer(TCP):
            window = packet[TCP].window

        # Windows
        if ttl <= 128:
            if window in [8192, 65535]:
                return "Windows"

        # Linux
        if ttl <= 64:
            if window in [5840, 29200]:
                return "Linux"

        # Android
        if ttl <= 64:
            if window and 5000 < window < 6000:
                return "Android"

        # macOS / iOS
        if ttl <= 64:
            if window == 65535:
                return "macOS / iOS"

        # Network devices
        if ttl > 128:
            return "Router / Network Device"

        # fallback
        if ttl <= 64:
            return "Linux-like"
        elif ttl <= 128:
            return "Windows-like"

    return "Unknown"

# ---------------- TCP STREAM PROCESSING ----------------
def process_tcp_stream(packet):
    if packet.haslayer(TCP) and packet.haslayer(Raw):
        ip = packet[IP]
        tcp = packet[TCP]
        payload = bytes(packet[Raw].load)

        key = (ip.src, ip.dst, tcp.sport, tcp.dport)

        if key not in tcp_streams:
            tcp_streams[key] = []

        tcp_streams[key].append((tcp.seq, payload))

# ---------------- REASSEMBLE ----------------
def reassemble_stream(stream_packets):
    stream_packets.sort(key=lambda x: x[0])
    data = b""
    for seq, payload in stream_packets:
        data += payload
    return data

# ---------------- FILE EXTRACTION ----------------
def extract_from_stream(data):
    # JPEG
    start = data.find(b'\xff\xd8')
    end = data.find(b'\xff\xd9')

    if start != -1 and end != -1:
        img = data[start:end+2]
        filename = f"extracted/recovered_{len(os.listdir('extracted'))}.jpg"
        with open(filename, "wb") as f:
            f.write(img)
        print("[+] JPEG Recovered:", filename)

    # PNG
    start = data.find(b'\x89PNG')
    end = data.find(b'IEND')

    if start != -1 and end != -1:
        img = data[start:end+8]
        filename = f"extracted/recovered_{len(os.listdir('extracted'))}.png"
        with open(filename, "wb") as f:
            f.write(img)
        print("[+] PNG Recovered:", filename)

# ---------------- RECONSTRUCT ----------------
def reconstruct_all_streams():
    for key in tcp_streams:
        data = reassemble_stream(tcp_streams[key])
        extract_from_stream(data)

    print("✅ Reconstruction Complete")

# ---------------- SAFE INSERT ----------------
def safe_insert(values, tag, index):
    tree.insert("", "end", values=values, tags=(tag,), iid=str(index))

# ---------------- PACKET CALLBACK ----------------
def packet_callback(packet):
    if packet.haslayer(IP):
        packet_list.append(packet)
        timestamps.append(time.time())

        process_tcp_stream(packet)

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

        elif packet.haslayer(ICMP):
            proto = "ICMP"

        ip_count[src] += 1
        if ip_count[src] > 10 and tag != "danger":
            tag = "warning"

        os_guess = detect_os(packet)

        index = len(packet_list) - 1

        root.after(0, safe_insert,
                   (src, dst, proto, info, os_guess),
                   tag, index)

# ---------------- SNIFF ----------------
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

# ---------------- LOAD PCAP ----------------
def load_pcap():
    file_path = filedialog.askopenfilename(filetypes=[("PCAP Files", "*.pcap")])
    if not file_path:
        return

    packets = rdpcap(file_path)
    for p in packets:
        packet_callback(p)

# ---------------- FILTER ----------------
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

            os_guess = detect_os(packet)

            if keyword in src.lower() or keyword in dst.lower() or keyword in proto.lower():
                tree.insert("", "end",
                            values=(src, dst, proto, "", os_guess),
                            iid=str(i))

# ---------------- PACKET DETAILS ----------------
def show_packet_details(event):
    item = tree.focus()
    if not item:
        return

    packet = packet_list[int(item)]

    win = tk.Toplevel(root)
    win.title("Packet Details")

    text = tk.Text(win)
    text.pack(fill=tk.BOTH, expand=True)

    text.insert(tk.END, packet.show(dump=True))

# ---------------- GRAPH ----------------
def update_graph():
    if len(timestamps) > 0:
        now = time.time()
        last = [t for t in timestamps if now - t < 10]

        ax.clear()
        ax.plot(range(len(last)), last)
        ax.set_title("Packets (Last 10 sec)")

        canvas.draw()

    root.after(2000, update_graph)

# ---------------- GUI ----------------
root = tk.Tk()
root.title("Advanced Packet Sniffer")
root.geometry("1100x750")

columns = ("Source IP", "Destination IP", "Protocol", "Info", "OS")
tree = ttk.Treeview(root, columns=columns, show="headings")

for col in columns:
    tree.heading(col, text=col)

tree.tag_configure("danger", background="red")
tree.tag_configure("warning", background="yellow")
tree.tag_configure("normal", background="white")

tree.pack(fill=tk.BOTH, expand=True)
tree.bind("<Double-1>", show_packet_details)

# FILTER
filter_frame = tk.Frame(root)
filter_frame.pack()

tk.Label(filter_frame, text="Filter:").pack(side=tk.LEFT)
filter_entry = tk.Entry(filter_frame)
filter_entry.pack(side=tk.LEFT)

tk.Button(filter_frame, text="Apply", command=apply_filter).pack(side=tk.LEFT)

# BUTTONS
btn_frame = tk.Frame(root)
btn_frame.pack()

tk.Button(btn_frame, text="Start", command=start_sniffing).pack(side=tk.LEFT, padx=10)
tk.Button(btn_frame, text="Stop", command=stop_sniffing).pack(side=tk.LEFT, padx=10)
tk.Button(btn_frame, text="Load PCAP", command=load_pcap).pack(side=tk.LEFT, padx=10)
tk.Button(btn_frame, text="Reconstruct Files", command=reconstruct_all_streams).pack(side=tk.LEFT, padx=10)

# GRAPH
fig, ax = plt.subplots()
canvas = FigureCanvasTkAgg(fig, master=root)
canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

update_graph()

# SAFE EXIT
def on_close():
    global sniffing
    sniffing = False
    root.destroy()

root.protocol("WM_DELETE_WINDOW", on_close)

root.mainloop()