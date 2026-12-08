#!/usr/bin/env python3
from __future__ import annotations

import bisect
import csv
import ctypes
import html
import http.client
import ipaddress
import json
import os
import platform
import queue
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont

APP = "FastIP"
VERSION = "4.0"
IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
NO_WINDOW = 0x08000000 if IS_WIN else 0
NEW_CONSOLE = 0x00000010
MAX_TARGETS = 65536
MAX_COL_W = 360

DATA_DIR = os.path.join(os.path.expanduser("~"), ".fastip")
OUI_FILE = os.path.join(DATA_DIR, "oui_full.tsv")
ONLINE_FILE = os.path.join(DATA_DIR, "online_vendors.json")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
LABELS_FILE = os.path.join(DATA_DIR, "labels.json")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")

DEFAULTS = {
    "ports": "22,80,443,445,3389,8080", "timeout": 1000, "threads": 100,
    "arp": True, "resolve": True, "web_title": True, "display": "All",
    "attempts": 1, "native_ping": True, "auto_min": 0,
    "theme": "system", "details": True,
    "sound_done": True, "sound_new": True, "sound_kind": "chime", "sound_file": "",
    "flash": True,
    "win": "1000x640", "hidden_cols": [],
}

PORT_PRESETS = {
    "Quick (6 ports)": "22,80,443,445,3389,8080",
    "Common (~70 ports)": "common",
    "Well-known (1-1023)": "1-1023",
    "All ports (1-65535)": "all",
    "Web": "80,443,8000,8080,8443",
    "Remote access": "22,23,3389,5900",
    "File sharing": "21,139,445,548",
    "Printers & cameras": "80,443,515,554,631,9100",
    "No port scan": "",
}


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1)
        os.replace(tmp, path)
    except OSError:
        pass


OUI_STATE = {"ready": False}
OUI: dict[str, str] = {
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd", "D83ADD": "Raspberry Pi Trading Ltd",
    "28CDC1": "Raspberry Pi Trading Ltd",
}
IEEE_LISTS = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
    "https://standards-oui.ieee.org/iab/iab.csv",
]
VIRTUAL_PREFIX = {
    "005056": "VMware", "000C29": "VMware", "000569": "VMware", "001C14": "VMware",
    "080027": "VirtualBox", "525400": "QEMU / KVM", "BC2411": "Proxmox",
    "00155D": "Hyper-V", "00163E": "Xen", "001C42": "Parallels", "0242": "Docker",
}
VIRTUAL_NAME_RE = re.compile(r"vmware|virtualbox|proxmox|qemu|xensource|xen project|parallels|"
                             r"hyper-v|pcs systems", re.I)
_SUFFIX = re.compile(
    r"[,\s]+(co\.?,?\s*ltd\.?|co\.?,?\s*limited|ltd\.?|limited|inc\.?|llc|l\.l\.c\.|gmbh|"
    r"corporation|corp\.?|s\.a\.|a/s|ag|b\.v\.|pte\.?\s*ltd\.?|s\.r\.l\.|plc|company)\s*$", re.I)


def short_vendor(name: str) -> str:
    n, prev = name.strip(), None
    while n != prev:
        prev = n
        n = _SUFFIX.sub("", n).strip(" ,.")
    return n or name


def load_oui() -> bool:
    ok = False
    try:
        with open(OUI_FILE, encoding="utf-8") as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition("\t")
                if k and v:
                    OUI[k] = v
        ok = True
    except OSError:
        pass
    for k, v in load_json(ONLINE_FILE, {}).items():
        OUI.setdefault(k, v)
    OUI_STATE["ready"] = ok
    return ok


def download_oui():
    entries, errors = {}, 0
    for url in IEEE_LISTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (FastIP)"})
            with urllib.request.urlopen(req, timeout=40) as r:
                text = r.read().decode("utf-8-sig", "replace")
            rows = csv.reader(text.splitlines())
            next(rows, None)
            for row in rows:
                if len(row) >= 3:
                    key = row[1].strip().upper()
                    if len(key) in (6, 7, 9) and re.fullmatch(r"[0-9A-F]+", key):
                        entries[key] = row[2].strip().replace("\t", " ")
        except Exception:
            errors += 1
    if not entries:
        raise RuntimeError("could not reach standards-oui.ieee.org")
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(OUI_FILE, "w", encoding="utf-8") as f:
        for k, v in entries.items():
            f.write(f"{k}\t{v}\n")
    OUI.update(entries)
    OUI_STATE["ready"] = True
    return len(entries), errors


def identify_mac(mac: str):
    if not mac:
        return "", ""
    h = mac.replace(":", "").upper()
    full = ""
    for n in (9, 7, 6):
        full = OUI.get(h[:n], "")
        if full:
            break
    for pre, plat in VIRTUAL_PREFIX.items():
        if h.startswith(pre):
            return f"Virtual \u00B7 {plat}", full or plat
    if full:
        if VIRTUAL_NAME_RE.search(full):
            return f"Virtual \u00B7 {short_vendor(full)}", full
        return short_vendor(full), full
    try:
        local = int(h[:2], 16) & 0x02
    except ValueError:
        local = 0
    if local:
        return "Private MAC", ""
    return ("Unknown", "") if OUI_STATE["ready"] else ("Loading...", "")


def vendor_db_info() -> str:
    try:
        age = int((time.time() - os.path.getmtime(OUI_FILE)) / 86400)
    except OSError:
        return "Vendor database: not downloaded yet"
    when = "today" if age == 0 else f"{age} day{'s' if age != 1 else ''} ago"
    return f"Vendor database: {len(OUI):,} entries, updated {when} (refreshes itself every 30 days)"


def vendor_db_stale() -> bool:
    try:
        return time.time() - os.path.getmtime(OUI_FILE) > 30 * 86400
    except OSError:
        return True


SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 515: "LPD", 548: "AFP",
    554: "RTSP", 631: "IPP", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8000: "HTTP-alt", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Printer",
}


def fmt_ports(ports) -> str:
    return ", ".join(f"{p} {SERVICES[p]}" if p in SERVICES else str(p) for p in ports)


@dataclass
class Opts:
    timeout: int = 1000
    threads: int = 100
    arp: bool = True
    resolve: bool = True
    ports: list = field(default_factory=list)
    attempts: int = 1
    native: bool = True
    web: bool = True


@dataclass
class Host:
    ip: str
    alive: bool = False
    replied: bool = False
    ping: int | None = None
    hostname: str = ""
    ports: list = field(default_factory=list)
    web: str = ""
    mac: str = ""
    vendor: str = ""
    vendor_full: str = ""
    note: str = ""
    new: bool = False

    @property
    def key(self) -> int:
        return int(ipaddress.IPv4Address(self.ip))


class _IPOPT(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class _ECHO(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong),
                ("RoundTripTime", ctypes.c_ulong), ("DataSize", ctypes.c_ushort),
                ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p), ("Options", _IPOPT)]


_icmp_ready = False


def native_ping(ip: str, timeout_ms: int):
    global _icmp_ready
    lib = ctypes.windll.iphlpapi
    if not _icmp_ready:
        lib.IcmpCreateFile.restype = ctypes.c_void_p
        lib.IcmpCreateFile.argtypes = []
        lib.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        lib.IcmpSendEcho.restype = ctypes.c_ulong
        lib.IcmpSendEcho.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
                                     ctypes.c_ushort, ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.c_ulong, ctypes.c_ulong]
        _icmp_ready = True
    h = lib.IcmpCreateFile()
    if not h or h == ctypes.c_void_p(-1).value:
        raise OSError("IcmpCreateFile failed")
    try:
        dest = struct.unpack("<I", socket.inet_aton(ip))[0]
        payload = b"FastIP"
        reply = ctypes.create_string_buffer(256)
        n = lib.IcmpSendEcho(h, dest, payload, len(payload), None, reply, len(reply), timeout_ms)
        if n == 0:
            return None
        e = _ECHO.from_buffer_copy(reply)
        if e.Status != 0 or e.Address != dest:
            return None
        return int(e.RoundTripTime)
    finally:
        lib.IcmpCloseHandle(h)


def system_ping(ip: str, timeout_ms: int):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout_ms / 1000 + 3, creationflags=NO_WINDOW)
    except Exception:
        return None
    out = p.stdout or ""
    if not re.search(r"ttl[=:]\s*\d+", out, re.I):
        return None
    t = re.search(r"([=<])\s*(\d+(?:[.,]\d+)?)\s*ms", out, re.I)
    if not t:
        return 0
    return 0 if t.group(1) == "<" else round(float(t.group(2).replace(",", ".")))


def ping_host(ip: str, o: Opts):
    for _ in range(max(1, o.attempts)):
        if IS_WIN and o.native:
            try:
                r = native_ping(ip, o.timeout)
            except Exception:
                o.native = False
                r = system_ping(ip, o.timeout)
        else:
            r = system_ping(ip, o.timeout)
        if r is not None:
            return r
    return None


MAC_RE = re.compile(r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")


def _norm_mac(m: str) -> str:
    mac = ":".join(p.zfill(2).upper() for p in re.split(r"[:-]", m))
    return "" if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else mac


def arp_lookup(ip: str) -> str:
    try:
        if IS_WIN:
            dest = struct.unpack("<I", socket.inet_aton(ip))[0]
            mac = ctypes.create_string_buffer(8)
            length = ctypes.c_ulong(6)
            r = ctypes.windll.iphlpapi.SendARP(ctypes.c_ulong(dest), ctypes.c_ulong(0),
                                               mac, ctypes.byref(length