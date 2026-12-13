"""PDF tool 6 — ARP spoofing / poisoning detector."""
from __future__ import annotations

import time
from collections import defaultdict


class ARPMonitor:
    def __init__(self, gateway_ips: set[str] | None = None):
        self.table: dict[str, str] = {}               # ip -> mac (learned)
        self.mac_ips: dict[str, set[str]] = defaultdict(set)
        self.requests: dict[str, float] = {}          # ip asked about -> ts
        self.gateways = gateway_ips or set()

    def seed(self, table: dict[str, str]) -> None:
        for ip, mac in table.items():
            self.table[ip] = mac.lower()
            self.mac_ips[mac.lower()].add(ip)

    def observe(self, op: str, ip: str, mac: str, target_ip: str | None = None,
                now: float | None = None) -> list[dict]:
        """op: 'request' | 'reply'. Returns detections as dicts."""
        now = now or time.time()
        mac = mac.lower()
        out: list[dict] = []
        if op == "request":
            if target_ip:
                self.requests[target_ip] = now
        else:
            asked = self.requests.pop(ip, None)
            if asked is None or now - asked > 5:
                out.append({"type": "unsolicited_reply", "severity": "low", "ip": ip, "mac": mac, "previous_mac": None,
                            "reason": f"Unsolicited ARP reply for {ip} (gratuitous ARP)."})
        known = self.table.get(ip)
        if known and known != mac:
            sev = "critical" if ip in self.gateways else "high"
            out = [d for d in out if d["type"] != "unsolicited_reply"]
            out.append({"type": "arp_spoofing", "severity": sev, "ip": ip, "mac": mac, "previous_mac": known,
                        "reason": f"IP {ip} moved from {known} to {mac}"
                                  + (" — this is the gateway: likely man-in-the-middle." if ip in self.gateways else ".")})
        self.table[ip] = mac
        self.mac_ips[mac].add(ip)
        if len(self.mac_ips[mac]) >= 4:
            out.append({"type": "arp_spoofing", "severity": "high", "ip": ip, "mac": mac, "previous_mac": known,
                        "reason": f"MAC {mac} claims {len(self.mac_ips[mac])} IPs: {sorted(self.mac_ips[mac])[:5]}."})
            self.mac_ips[mac] = {ip}
        return out
