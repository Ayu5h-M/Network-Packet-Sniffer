# 🛡️ Advanced Network Packet Sniffer & Analyzer

## 📌 Overview

This project is a **GUI-based Advanced Network Packet Sniffer and Analyzer** built using **Python**, **Tkinter**, and **Scapy**.
It captures live network packets, analyzes them, reconstructs TCP streams, and even extracts files like images from network traffic.

This tool is inspired by real-world tools like Wireshark but implemented in a simplified and extensible way for learning and experimentation.

---

## 🚀 Features

### 🔍 Packet Sniffing

* Capture live network packets in real-time
* Supports multiple protocols:

  * TCP
  * UDP
  * ICMP

### 📊 Live Traffic Visualization

* Displays packet activity graph (last 10 seconds)
* Real-time update of network traffic

### 🧠 OS Fingerprinting

* Detects probable OS based on:

  * TTL (Time To Live)
  * TCP Window Size
* Identifies:

  * Windows
  * Linux
  * Android
  * macOS/iOS
  * Network devices

### 📦 TCP Stream Reassembly

* Groups packets into TCP streams
* Reassembles data based on sequence numbers

### 🖼️ File Extraction

* Extracts files from network traffic:

  * JPEG images
  * PNG images
* Saves extracted files in `/extracted` folder

### ⚠️ Traffic Highlighting

* **Red (Danger):**

  * Suspicious ports (e.g., FTP - 21, Telnet - 23)
* **Yellow (Warning):**

  * High packet frequency from a single IP
* **White (Normal):**

  * Regular traffic

### 🔎 Packet Filtering

* Filter packets by:

  * Source IP
  * Destination IP
  * Protocol

### 📂 PCAP File Support

* Load and analyze `.pcap` files
* Replays packets into the analyzer

### 📑 Packet Inspection

* Double-click any packet to view full details
* Uses Scapy’s packet decoding

---

## 🛠️ Technologies Used

* **Python 3**
* **Tkinter** – GUI
* **Scapy** – Packet sniffing & analysis
* **Matplotlib** – Graph visualization
* **Threading** – Background sniffing

---

## 📁 Project Structure

```
.
├── sniffer.py                # Main application file
├── extracted/            # Recovered files (auto-created)
└── README.md             # Project documentation
```

---

## ⚙️ Installation

### 1. Clone Repository

```bash
git clone https://github.com/your-username/packet-sniffer.git
cd packet-sniffer
```

### 2. Install Dependencies

```bash
pip install scapy matplotlib
```

### 3. Run the Application

```bash
python sniffer.py
```

---

## ▶️ How to Use

### 🔴 Start Sniffing

* Click **Start**
* Begins capturing live packets

### ⛔ Stop Sniffing

* Click **Stop**
* Stops packet capture safely

### 📂 Load PCAP File

* Click **Load PCAP**
* Select a `.pcap` file for analysis

### 🔎 Apply Filter

* Enter keyword (IP / protocol)
* Click **Apply**

### 🖱️ View Packet Details

* Double-click any packet row

### 📦 Reconstruct Files

* Click **Reconstruct Files**
* Extracts images from TCP streams

---

## ⚡ How It Works (Technical Flow)

1. **Packet Capture**

   * Uses `scapy.sniff()`

2. **Packet Processing**

   * Extracts IP, protocol, ports
   * Performs OS detection

3. **Stream Handling**

   * TCP packets grouped by:

     ```
     (src IP, dst IP, src port, dst port)
     ```

4. **Reassembly**

   * Sorts packets using sequence numbers

5. **File Extraction**

   * Searches for file signatures:

     * JPEG: `FFD8 → FFD9`
     * PNG: `89PNG → IEND`

---

## ⚠️ Limitations

* OS detection is heuristic-based (not 100% accurate)
* Only supports basic file types (JPEG, PNG)
* No deep packet inspection (DPI)
* No encrypted traffic analysis (HTTPS, TLS)

---

## 🔮 Future Improvements

* Wireshark-style filter syntax (e.g., `ip == x && tcp`)
* Live filtering without clearing packets
* Protocol hierarchy tree
* DNS & HTTP parsing
* File reconstruction (PDF, ZIP, EXE)
* Geo-IP mapping
* Export reports (CSV / JSON)
* Dark mode UI

---

## 🧪 Use Cases

* Cybersecurity learning
* Network debugging
* Traffic analysis
* Educational projects
* Ethical hacking practice

---

## ⚠️ Disclaimer

This tool is intended **for educational purposes only**.
Do not use it on networks without proper authorization.

---

## 👨‍💻 Author

**Ayush**
Cybersecurity & Full Stack Enthusiast

---

## ⭐ Contribute

Feel free to fork, improve, and submit pull requests!

---
