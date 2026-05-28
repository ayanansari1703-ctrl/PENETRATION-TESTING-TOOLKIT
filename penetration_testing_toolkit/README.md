# Penetration Testing Toolkit

A modular, professional-grade cybersecurity reconnaissance toolkit built entirely in Python.
Designed for educational purposes and **authorized** penetration testing engagements.

---

## Ethical Use Warning

> **This tool is for educational and authorized testing only.**
> Scanning or probing systems without explicit written permission is **illegal**.
> The authors assume **no liability** for misuse of this software.

---

## Features

| Module | Description |
|---|---|
| **Port Scanner** | Multi-threaded TCP port scanner with service detection |
| **Banner Grabber** | Retrieves service banners to fingerprint running software |
| **DNS Lookup** | Resolves A, AAAA, MX, NS, TXT, CNAME, SOA records |
| **WHOIS Lookup** | Fetches domain registration and registrar information |
| **Subdomain Scanner** | Discovers live subdomains using a built-in 80-entry wordlist |
| **Ping Sweep** | Detects active hosts across IP ranges (single, CIDR, hyphen) |
| **Report System** | Auto-saves every scan as a timestamped JSON report |
| **Rich UI** | Hacker-style ASCII banner, tables, progress bars, panels |

---

## Requirements

- Python 3.8 or higher
- Windows / Linux / macOS

### Python Packages

```
rich>=13.0.0
python-whois>=0.9.0
dnspython>=2.4.0
```

---

## Installation

```bash
# 1. Navigate to the project folder
cd penetration_testing_toolkit

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the toolkit
python main.py
```

> **No virtual environment needed** — just install and run.

---

## Usage

```bash
python main.py
```

You will see the interactive menu:

```
 [1]  Port Scanner      Scan open TCP ports on a target host
 [2]  Banner Grabber    Retrieve service banners from open ports
 [3]  DNS Lookup        Resolve DNS records for a domain
 [4]  WHOIS Lookup      Fetch domain registration information
 [5]  Subdomain Scanner Discover active subdomains
 [6]  Ping Sweep        Find active hosts on a network range
 [7]  View Reports      Browse saved scan reports
 [8]  Help              Show usage information
 [9]  Exit              Quit the toolkit
```

### Safe Test Targets

| Target | What to test |
|---|---|
| `scanme.nmap.org` | Port scanner, banner grabber (nmap's official test host) |
| `example.com` | DNS lookup, WHOIS lookup |
| `127.0.0.1` | Port scanner on your own machine |
| `192.168.1.0/24` | Ping sweep on your own LAN |

---

## Project Structure

```
penetration_testing_toolkit/
|
+-- main.py                   Entry point & menu system
+-- requirements.txt          Python dependencies
+-- README.md                 This file
+-- .gitignore
|
+-- reports/                  Auto-saved JSON scan reports
|
+-- modules/
    +-- __init__.py
    +-- port_scanner.py       TCP port scanning
    +-- banner_grabber.py     Service banner retrieval
    +-- dns_lookup.py         DNS record resolution
    +-- whois_lookup.py       WHOIS registration data
    +-- subdomain_scanner.py  Subdomain enumeration
    +-- ping_sweep.py         ICMP host discovery
```

---

## Technologies Used

- **Python 3** — Core language
- **rich** — Beautiful terminal UI (tables, panels, progress bars)
- **socket** — TCP/UDP networking and DNS resolution
- **dnspython** — Advanced DNS record queries
- **python-whois** — WHOIS data retrieval
- **concurrent.futures** — Multi-threaded scanning
- **subprocess** — Cross-platform ping execution
- **ipaddress** — CIDR and IP range parsing
- **json** — Report serialization

---

## Report System

Every scan automatically saves a JSON report to `reports/`:

```json
{
    "target": "scanme.nmap.org",
    "ip": "45.33.32.156",
    "open_ports": [
        {"port": 22, "status": "open", "service": "SSH", "banner": ""}
    ],
    "total_scanned": 30,
    "duration": 4.21,
    "scan_time": "2024-01-15 14:30:22"
}
```

---

## Future Improvements

- SSL/TLS certificate inspector
- HTTP header analyser
- Custom wordlist file support
- HTML/PDF report export
- CVE lookup integration

---

## License

MIT License — free to use for educational and authorized testing purposes.
