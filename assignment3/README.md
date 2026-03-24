# Network Scanning Tools

## Project Description

This project contains three Python programs that automate common network scanning tasks:
- **Ping Scanner** – checks if hosts are reachable and measures response time
- **ARP Scanner** – reads the local ARP table to find IP and MAC address mappings
- **Nmap Scanner** – runs Nmap scans with multiple scan type options

These tools use Python's `subprocess` module to run system commands and parse their output.

---

## Folder Structure

```
network-scanning-tools/
├── ping_scanner.py
├── arp_scanner.py
├── nmap_scanner.py
├── README.md
└── screenshots/
    ├── ping_scanner.png
    ├── arp_scanner.png
    └── nmap_scanner.png
```

---

## Requirements

- Python 3.6 or higher
- Nmap (for nmap_scanner.py only)
- Ping and ARP are built into all operating systems

---

## How to Install Nmap

**Windows:**
1. Go to https://nmap.org/download.html
2. Download the Windows installer (.exe)
3. Run the installer and follow the steps
4. Restart your terminal after installation

**Linux:**
```bash
sudo apt-get install nmap
```

**Mac:**
```bash
brew install nmap
```

To verify installation:
```bash
nmap --version
```

---

## How to Run Each Program

### 1. Ping Scanner
```bash
python ping_scanner.py
```
or on Linux/Mac:
```bash
python3 ping_scanner.py
```

### 2. ARP Scanner
```bash
python arp_scanner.py
```

### 3. Nmap Scanner
```bash
python nmap_scanner.py
```
> Note: OS detection scan (-O) requires administrator/root privileges.
> On Linux/Mac run: `sudo python3 nmap_scanner.py`

---

## Example Usage

### Ping Scanner
```
=== Ping Scanner ===
Ping single host? (y/n): y
Enter hostname or IP: google.com

Pinging google.com...

=============================================
Host                 Status          Avg Time
---------------------------------------------
google.com           Reachable       15ms
=============================================
```

### ARP Scanner
```
=== ARP Scanner ===
Scanning ARP table...

===============================================
IP Address           MAC Address
-----------------------------------------------
192.168.1.1          AA:BB:CC:DD:EE:FF
192.168.1.10         11:22:33:44:55:66
-----------------------------------------------
Total entries: 2
===============================================

Save results to file? (y/n): n
```

### Nmap Scanner
```
=== Nmap Scanner ===

Nmap is installed.

Enter target IP or network (e.g. 192.168.1.1): 192.168.1.1

Select scan type:
1. Basic Host Discovery (-sn)
2. Port Scan (1-1000)
3. Custom Port Range
4. Service Version Detection (-sV)
5. OS Detection (-O)

Enter choice (1-5): 2

Running: nmap -p 1-1000 192.168.1.1
Scanning... (this may take a while)

Scan completed successfully
Results:
=============================================
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
=============================================
```

---

## Notes

- Only scan networks and systems you own or have explicit permission to scan.
- Unauthorized scanning is illegal and unethical.
- Always test on your own local network or localhost (127.0.0.1) first.
