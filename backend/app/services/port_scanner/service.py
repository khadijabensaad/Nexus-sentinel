"""PDF tool 1 — Multithreaded TCP/UDP port scanner with banner identification.

Uses TCP connect() scans (no raw sockets, no admin rights needed). UDP uses
protocol-specific probes; without a reply the port is reported "open|filtered"
— the honest answer for UDP. Every target is scope-checked, port count is
capped and a per-connection delay keeps the scan polite.
"""
from __future__ import annotations

import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from app.core.config import get_settings
from app.core.scope import ensure_in_scope

WELL_KNOWN = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 80: "http", 110: "pop3", 123: "ntp",
    135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    514: "syslog", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1883: "mqtt",
    2222: "ssh-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

BANNER_PATTERNS = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.I), "ssh", "OpenSSH"),
    (re.compile(r"SSH-[\d.]+-([\w.\-]+)", re.I), "ssh", None),
    (re.compile(r"Server:\s*nginx/?([\d.]*)", re.I), "http", "nginx"),
    (re.compile(r"Server:\s*Apache/?([\d.]*)", re.I), "http", "Apache httpd"),
    (re.compile(r"Server:\s*Microsoft-IIS/?([\d.]*)", re.I), "http", "Microsoft IIS"),
    (re.compile(r"Server:\s*uvicorn", re.I), "http", "uvicorn"),
    (re.compile(r"Server:\s*([^\r\n]+)", re.I), "http", None),
    (re.compile(r"220[- ].*vsFTPd ([\d.]+)", re.I), "ftp", "vsftpd"),
    (re.compile(r"220[- ].*ProFTPD ([\d.]+)", re.I), "ftp", "ProFTPD"),
    (re.compile(r"220[- ].*Postfix", re.I), "smtp", "Postfix"),
    (re.compile(r"220[- ]", re.I), "ftp/smtp", None),
    (re.compile(r"redis_version:([\d.]+)", re.I), "redis", "Redis"),
    (re.compile(r"mysql_native_password|([\d.]+)-MariaDB", re.I), "mysql", "MySQL/MariaDB"),
]

UDP_PROBES = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    123: b"\x1b" + 47 * b"\0",
    161: bytes.fromhex("302602010104067075626c6963a019020400000001020100020100300b300906052b060102010500"),
}


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    service: str = "unknown"
    product: str | None = None
    version: str | None = None
    banner: str | None = None


@dataclass
class ScanReport:
    host: str
    results: list[PortResult] = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state in ("open", "open|filtered")]


def identify_service(port: int, banner: str | None) -> tuple[str, str | None, str | None]:
    name = WELL_KNOWN.get(port, "unknown")
    if banner:
        for pat, svc, product in BANNER_PATTERNS:
            m = pat.search(banner)
            if m:
                version = m.group(1) if m.groups() and m.group(1) else None
                if product is None and version:
                    product, version = version.strip()[:120], None
                return (svc if svc != "ftp/smtp" else name), product, version
    return name, None, None


def grab_banner(host: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8000, 8080, 8081, 8443, 443, 9200) or WELL_KNOWN.get(port, "").startswith("http"):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NexusSentinel-Audit\r\n\r\n".encode())
            elif port == 6379:
                s.sendall(b"INFO server\r\n")
            data = s.recv(1024)
            text = data.decode("latin-1", errors="replace").strip()
            return text[:512] or None
    except OSError:
        return None


def tcp_probe(host: str, port: int, timeout: float) -> str:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((host, port))
        if code == 0:
            return "open"
        return "closed" if code in (111, 10061, 61) else "filtered"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "filtered"
    finally:
        s.close()


def udp_probe(host: str, port: int, timeout: float) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.send(UDP_PROBES.get(port, b"\x00"))
        s.recv(1024)
        return "open"
    except ConnectionRefusedError:
        return "closed"  # ICMP port unreachable
    except (socket.timeout, TimeoutError):
        return "open|filtered"
    except OSError:
        return "filtered"
    finally:
        s.close()


def scan_host(host: str, ports: list[int], protocol: str = "tcp", grab_banners: bool = True,
              concurrency: int | None = None, progress=None) -> ScanReport:
    ensure_in_scope(host)
    s = get_settings()
    timeout = s.scan_timeout_s
    workers = max(1, min(concurrency or s.scan_concurrency, s.scan_concurrency))
    delay = s.scan_delay_ms / 1000
    start = time.monotonic()
    report = ScanReport(host=host)
    probe = tcp_probe if protocol == "tcp" else udp_probe

    def _one(p: int) -> PortResult:
        time.sleep(delay)
        return PortResult(port=p, protocol=protocol, state=probe(host, p, timeout))

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_one, p) for p in ports]
        for i, f in enumerate(as_completed(futs)):
            report.results.append(f.result())
            if progress and i % 50 == 0:
                progress(i + 1, len(ports))
    report.results.sort(key=lambda r: r.port)
    for r in report.results:
        if r.state == "open" and protocol == "tcp":
            r.banner = grab_banner(host, r.port, timeout) if grab_banners else None
        if r.state.startswith("open"):
            r.service, r.product, r.version = identify_service(r.port, r.banner)
    report.duration_s = round(time.monotonic() - start, 3)
    return report
