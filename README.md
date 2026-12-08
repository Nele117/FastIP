# FastIP

A fast, zero-dependency desktop IP and port scanner built with Python and Tkinter. Designed as a lightweight, modern alternative to Angry IP Scanner with native ICMP probing, automatic IEEE MAC vendor identification, web title scraping, and new-device monitoring.

## Features

- **Zero External Dependencies:** Runs purely on the Python 3 standard library (`tkinter`, `ctypes`, `socket`, `concurrent.futures`).
- **Fast Host Discovery:** Uses native Windows ICMP API (`iphlpapi.dll`) without spawning `ping.exe` processes or requiring admin privileges, with automatic fallback on Linux and macOS.
- **ARP Ping-Blocker Detection:** Identifies hosts that drop ICMP echo requests by inspecting local ARP tables.
- **Multi-Protocol Hostname Resolution:** Resolves device names via Reverse DNS, NetBIOS (UDP 137), and mDNS/Bonjour (UDP 5353).
- **Vendor & Virtualization Identification:** Automatically downloads and caches the full IEEE OUI/MA-M/MA-S/IAB registries and flags virtual interfaces (VMware, VirtualBox, QEMU/KVM, Proxmox, Hyper-V, Docker) as well as randomized/private MACs.
- **Multi-Threaded Port Scanner & Web Scraper:** Scans custom port lists, ranges, or built-in presets (`Quick`, `Common`, `Well-known`, `All`) and extracts `<title>` tags from active HTTP/HTTPS services.
- **Network Watcher & Alerts:** Tracks seen MAC addresses per subnet, highlights newly joined devices, supports scheduled auto-rescans, and triggers audio chimes or taskbar flashes.
- **Built-in Device Tools:** Context menu actions for Wake-on-LAN (magic packets), RDP (`mstsc`), continuous ping, browser launch, custom device labels, and CSV export.
- **Light & Dark Themes:** Follows system theme automatically on Windows or can be toggled manually.

## Requirements

- **Python 3.10+** (uses PEP 604 `X | Y` union type annotations)
- **Tkinter** (included with standard Windows/macOS Python installers; on Debian/Ubuntu install via `sudo apt install python3-tk`)

## Quick Start

```bash
git clone [https://github.com/Nele117/FastIP.git](https://github.com/Nele117/FastIP.git)
cd FastIP
python fastip.py