"""PDF tool 2 — Subnet discovery (Ping sweep + ARP discovery).

* Ping sweep uses the OS `ping` binary concurrently (works without admin rights).
* ARP discovery uses Scapy broadcast ARP when the process has raw-socket
  privileges (root on Linux, Administrator + Npcap on Windows); otherwise it
  falls back to reading the OS neighbour/ARP cache, which still reveals hosts
  that answered the ping sweep — useful when ICMP is blocked by host firewalls
  but the host talked on the LAN.
"""
from __future__ import annotations

import ipaddress
import os
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from app.core.config import get_settings
from app.core.scope import expand_targets

OUI_VENDORS = {
    "00:50:56": "VMware", "00:0c:29": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "00:1b:63": "Apple", "3c:22:fb": "Apple",
    "00:17:88": "Philips Hue", "18:b4:30": "Nest", "00:1a:11": "Google", "f4:f5:d8": "Google",
    "00:00:0c": "Cisco", "00:1e:13": "Cisco", "70:4c:a5": "Fortinet", "00:09:0f": "Fortinet",
    "e4:5f:01": "Raspberry Pi", "00:15:5d": "Hyper-V", "02:42:ac": "Docker",
}


@dataclass
class DiscoveredHost:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    methods: tuple[str, ...] = ()
    rtt_ms: float | None = None


def is_privileged() -> bool:
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def capabilities() -> dict:
    try:
        import scapy  # noqa: F401
        has_scapy = True
    except Exception:
        has_scapy = False
    priv = is_privileged()
    return {
        "platform": platform.system(),
        "privileged": priv,
        "scapy": has_scapy,
        "arp_broadcast": priv and has_scapy,
        "ping_sweep": True,
        "arp_cache": True,
        "notes": ("Raw-socket ARP discovery and packet capture need root on Linux/macOS or an Administrator "
                  "shell with Npcap on Windows. Without them, NEXUS uses ping sweep + the OS ARP cache."),
    }


def vendor_for(mac: str | None) -> str | None:
    if not mac:
        return None
    return OUI_VENDORS.get(mac.lower()[:8])


_RTT = re.compile(r"time[=<]([\d.]+)\s*ms", re.I)


def ping(ip: str, timeout_s: float = 1.0) -> float | None:
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_s * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_s))), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 2)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    m = _RTT.search(out.stdout)
    return float(m.group(1)) if m else 0.0


def read_arp_cache() -> dict[str, str]:
    """Return {ip: mac} from the operating system's neighbour table."""
    table: dict[str, str] = {}
    mac_re = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.I)
    try:
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        table[parts[0]] = parts[3].lower()
            return table
        cmd = ["arp", "-a"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            ipm = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            macm = mac_re.search(line)
            if ipm and macm:
                table[ipm.group(1)] = macm.group(0).replace("-", ":").lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return table


def arp_broadcast(cidr: str, timeout_s: float = 2.0) -> dict[str, str]:
    from scapy.all import ARP, Ether, srp  # type: ignore

    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), timeout=timeout_s, verbose=False)
    return {r.psrc: r.hwsrc.lower() for _, r in ans}


def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None


def discover(target: str, methods: tuple[str, ...] = ("ping", "tcp", "arp"), resolve: bool = True) -> list[DiscoveredHost]:
    s = get_settings()
    hosts = expand_targets(target)  # enforces allowlist + size limit
    found: dict[str, DiscoveredHost] = {}

    if "ping" in methods:
        with ThreadPoolExecutor(max_workers=min(64, s.scan_concurrency)) as ex:
            for ip, rtt in zip(hosts, ex.map(lambda h: ping(h, max(1.0, s.scan_timeout_s)), hosts)):
                if rtt is not None:
                    found[ip] = DiscoveredHost(ip=ip, methods=("icmp",), rtt_ms=rtt)

    if "tcp" in methods:
        # TCP liveness: an open port OR a RST (closed) both prove the host is up — works when ICMP is filtered
        from app.services.port_scanner.service import tcp_probe

        def _alive(ip: str) -> bool:
            return any(tcp_probe(ip, p, s.scan_timeout_s) in ("open", "closed") for p in (80, 443, 22, 445, 3389))

        todo = [h for h in hosts if h not in found]
        with ThreadPoolExecutor(max_workers=min(32, s.scan_concurrency)) as ex:
            for ip, ok in zip(todo, ex.map(_alive, todo)):
                if ok:
                    found[ip] = DiscoveredHost(ip=ip, methods=("tcp",))

    if "arp" in methods:
        allowed = set(hosts)
        arp: dict[str, str] = {}
        if capabilities()["arp_broadcast"]:
            try:
                net = ipaddress.ip_network(target, strict=False)
                arp = arp_broadcast(str(net))
            except Exception:
                arp = {}
        arp.update({k: v for k, v in read_arp_cache().items() if k not in arp})
        for ip, mac in arp.items():
            if ip not in allowed:
                continue
            h = found.get(ip) or DiscoveredHost(ip=ip)
            h.mac = mac
            h.methods = tuple(sorted(set(h.methods) | {"arp"}))
            found[ip] = h

    for h in found.values():
        h.vendor = vendor_for(h.mac)
        if resolve:
            h.hostname = reverse_dns(h.ip)
    return sorted(found.values(), key=lambda x: tuple(int(p) for p in x.ip.split(".")) if "." in x.ip else (0,))


def guess_device_type(hostname: str | None, vendor: str | None, ports: list[int]) -> str:
    name = (hostname or "").lower()
    v = (vendor or "").lower()
    pset = set(ports)
    if any(k in name for k in ("fw", "firewall", "pfsense", "opnsense")) or "fortinet" in v:
        return "firewall"
    if any(k in name for k in ("router", "gateway", "gw")) or name.endswith(".1"):
        return "router"
    if "switch" in name or "cisco" in v:
        return "switch"
    if v in ("vmware", "virtualbox", "qemu/kvm", "hyper-v", "docker"):
        return "vm"
    if any(k in v for k in ("hue", "nest", "raspberry")) or 1883 in pset:
        return "iot"
    if pset & {22, 25, 53, 80, 443, 3306, 5432, 6379, 8080}:
        return "server"
    if pset & {135, 139, 445, 3389, 5900}:
        return "computer"
    return "unknown"
