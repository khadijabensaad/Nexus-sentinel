"""PDF tool 7 — SYN flood detector (defensive only: it never sends packets).

For each destination (ip:port) it keeps a sliding window of SYNs, server
SYN-ACKs and completing ACKs. A flood is flagged when the SYN rate crosses a
threshold AND the handshake completion ratio collapses — the signature of
half-open connections exhausting the backlog. The same state also flags
horizontal/vertical port scans (one source touching many ports with SYNs).
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class SynVerdict:
    kind: str  # syn_flood | port_scan
    target: str
    syn_count: int
    completed: int
    ratio: float
    sources: int
    severity: str
    window_s: int


class SynFloodDetector:
    def __init__(self, window_s: int = 10, syn_threshold: int = 150, ratio_threshold: float = 0.25,
                 scan_port_threshold: int = 25):
        self.window_s = window_s
        self.syn_threshold = syn_threshold
        self.ratio_threshold = ratio_threshold
        self.scan_port_threshold = scan_port_threshold
        self._syn: dict[str, deque] = defaultdict(deque)        # dst -> (ts, src)
        self._ack: dict[str, deque] = defaultdict(deque)        # dst -> ts of completing ACK
        self._pending: dict[tuple, float] = {}                   # (src, sport, dst, dport) -> ts of SYN
        self._scan: dict[str, deque] = defaultdict(deque)       # src -> (ts, dst:port)
        self._last_alert: dict[str, float] = {}

    def _trim(self, q: deque, now: float) -> None:
        while q and now - (q[0][0] if isinstance(q[0], tuple) else q[0]) > self.window_s:
            q.popleft()

    def observe(self, pkt: dict) -> None:
        if pkt.get("proto") != "TCP":
            return
        flags = pkt.get("flags") or ""
        now = pkt.get("ts", time.time())
        src, dst, sport, dport = pkt.get("src"), pkt.get("dst"), pkt.get("sport"), pkt.get("dport")
        if flags == "S":
            key = f"{dst}:{dport}"
            self._syn[key].append((now, src))
            self._pending[(src, sport, dst, dport)] = now
            self._scan[src].append((now, f"{dst}:{dport}"))
        elif flags == "A":
            if self._pending.pop((src, sport, dst, dport), None) is not None:
                self._ack[f"{dst}:{dport}"].append(now)
        if len(self._pending) > 200_000:  # bound memory under attack
            cutoff = now - self.window_s
            self._pending = {k: v for k, v in self._pending.items() if v >= cutoff}

    def evaluate(self, now: float | None = None) -> list[SynVerdict]:
        now = now or time.time()
        out: list[SynVerdict] = []
        for key in list(self._syn):
            q, acks = self._syn[key], self._ack[key]
            self._trim(q, now)
            self._trim(acks, now)
            if not q:
                del self._syn[key]
                continue
            syn, done = len(q), len(acks)
            ratio = done / syn if syn else 1.0
            if syn >= self.syn_threshold and ratio < self.ratio_threshold and self._cooldown(f"flood:{key}", now):
                sev = "critical" if syn >= self.syn_threshold * 5 else "high"
                out.append(SynVerdict("syn_flood", key, syn, done, round(ratio, 3), len({s for _, s in q}), sev, self.window_s))
        for src in list(self._scan):
            q = self._scan[src]
            self._trim(q, now)
            if not q:
                del self._scan[src]
                continue
            targets = {t for _, t in q}
            ports = {t.rsplit(":", 1)[1] for t in targets}
            if len(ports) >= self.scan_port_threshold and self._cooldown(f"scan:{src}", now):
                out.append(SynVerdict("port_scan", src, len(q), 0, 0.0, 1,
                                      "high" if len(ports) > 200 else "medium", self.window_s))
        return out

    def _cooldown(self, key: str, now: float, seconds: float = 60) -> bool:
        if now - self._last_alert.get(key, 0) < seconds:
            return False
        self._last_alert[key] = now
        return True
