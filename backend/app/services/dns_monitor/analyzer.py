"""PDF tool 5 — Passive DNS analysis.

Heuristics (each produces an explainable reason):
  * blocklisted domain (local blocklist file / IoC store)
  * high-entropy or very long labels (DGA, encoded payloads)
  * tunneling: many unique sub-labels under one base domain from one client
  * low-reputation TLDs (informational)
"""
from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

from app.core.config import get_settings

SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "work", "rest"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(q: str) -> str:
    parts = q.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else q


def load_blocklist() -> set[str]:
    p = Path(get_settings().local_blocklist_path)
    if not p.exists():
        return set()
    return {ln.strip().lower() for ln in p.read_text().splitlines() if ln.strip() and not ln.startswith("#")}


class DNSAnalyzer:
    def __init__(self, tunnel_window_s: int = 60, tunnel_unique_threshold: int = 30):
        self.blocklist = load_blocklist()
        self.window = tunnel_window_s
        self.threshold = tunnel_unique_threshold
        self._labels: dict[tuple[str, str], deque] = defaultdict(deque)
        self.stats = Counter()
        self.top_domains: Counter = Counter()

    def analyze(self, client: str, query: str, now: float | None = None) -> list[tuple[str, str, str]]:
        """Return [(event_type, severity, reason)] for one query."""
        now = now or time.time()
        q = query.lower().rstrip(".")
        base = base_domain(q)
        self.stats["queries"] += 1
        self.top_domains[base] += 1
        out = []
        if q in self.blocklist or base in self.blocklist:
            out.append(("dns_suspicious", "high", f"Domain {base} is on the local blocklist."))
        first = q.split(".")[0]
        ent = shannon_entropy(first)
        if len(first) >= 20 and ent >= 3.8:
            out.append(("dns_suspicious", "medium", f"High-entropy label ({ent:.2f} bits/char, {len(first)} chars) — possible DGA or encoded data."))
        if len(q) > 100:
            out.append(("dns_suspicious", "medium", f"Unusually long query ({len(q)} chars)."))
        tld = q.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS and not out:
            out.append(("dns_suspicious", "low", f"Query to low-reputation TLD .{tld}."))
        key = (client, base)
        dq = self._labels[key]
        dq.append((now, first))
        while dq and now - dq[0][0] > self.window:
            dq.popleft()
        uniq = len({lbl for _, lbl in dq})
        if uniq >= self.threshold:
            out.append(("dns_tunneling", "high",
                        f"{uniq} unique sub-domains of {base} from {client} in {self.window}s — DNS tunneling pattern."))
            dq.clear()
        if out:
            self.stats["suspicious"] += 1
        return out
