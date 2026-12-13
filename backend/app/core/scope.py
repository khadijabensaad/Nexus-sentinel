"""Authorized-scope enforcement and rate limiting.

Every active module (discovery, port scan, audits, firewall mapping) must call
`ensure_in_scope` before touching a target. Targets outside the configured
allowlist are refused with ScopeError — there is no override flag.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import deque
from urllib.parse import urlparse

from app.core.config import get_settings


class ScopeError(PermissionError):
    pass


class RateLimitError(RuntimeError):
    pass


def _parse_allowlist(raw: str) -> tuple[list[ipaddress._BaseNetwork], set[str]]:
    nets, hosts = [], set()
    for item in (x.strip() for x in raw.split(",")):
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            hosts.add(item.lower())
    return nets, hosts


def _resolve(host: str) -> list[ipaddress._BaseAddress]:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
        return list({ipaddress.ip_address(i[4][0]) for i in infos})
    except socket.gaierror:
        return []


def host_in_scope(host: str, lab: bool = False) -> bool:
    s = get_settings()
    nets, hosts = _parse_allowlist(s.lab_allowlist if lab else s.scan_allowlist)
    if host.lower() in hosts:
        return True
    addrs = _resolve(host)
    if not addrs:
        return False
    # every resolved address must be inside an allowed network
    return all(any(a in n for n in nets) for a in addrs)


def ensure_in_scope(host: str, lab: bool = False) -> None:
    if not host_in_scope(host, lab=lab):
        scope = "lab allowlist" if lab else "scan allowlist"
        raise ScopeError(f"Target '{host}' is outside the authorized {scope}. Add it to "
                         f"{'LAB_ALLOWLIST' if lab else 'SCAN_ALLOWLIST'} only if you are authorized to test it.")


def ensure_url_in_scope(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError("Only http(s) URLs with a hostname are accepted.")
    ensure_in_scope(parsed.hostname)
    return parsed.hostname


def expand_targets(target: str, max_hosts: int | None = None) -> list[str]:
    """Expand a CIDR / single host into a list, enforcing scope and size limits."""
    s = get_settings()
    limit = max_hosts or s.scan_max_hosts
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        ensure_in_scope(target)
        return [target]
    if net.num_addresses > limit + 2:
        raise ScopeError(f"Range {target} has {net.num_addresses} addresses; the limit is {limit}.")
    nets, _ = _parse_allowlist(s.scan_allowlist)
    if not any(net.subnet_of(n) for n in nets if n.version == net.version):
        raise ScopeError(f"Range {target} is not fully contained in the authorized scan allowlist.")
    hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
    return hosts


def parse_ports(spec: str) -> list[int]:
    s = get_settings()
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if a > b:
                a, b = b, a
            ports.update(range(max(1, a), min(65535, b) + 1))
        else:
            ports.add(int(part))
    out = sorted(p for p in ports if 1 <= p <= 65535)
    if not out:
        raise ValueError("No valid ports in specification.")
    if len(out) > s.scan_max_ports:
        raise ScopeError(f"{len(out)} ports requested; the limit is {s.scan_max_ports}.")
    return out


class SlidingWindowLimiter:
    """Simple per-key sliding-window rate limiter (thread-safe)."""

    def __init__(self, max_calls: int, period_s: float):
        self.max_calls, self.period = max_calls, period_s
        self._calls: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._calls.setdefault(key, deque())
            while q and now - q[0] > self.period:
                q.popleft()
            if len(q) >= self.max_calls:
                raise RateLimitError(f"Rate limit reached: {self.max_calls} operations per {int(self.period)}s.")
            q.append(now)


_scan_limiter: SlidingWindowLimiter | None = None


def scan_limiter() -> SlidingWindowLimiter:
    global _scan_limiter
    if _scan_limiter is None:
        _scan_limiter = SlidingWindowLimiter(get_settings().scans_per_minute, 60)
    return _scan_limiter
