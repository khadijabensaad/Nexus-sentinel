"""PDF tool 11 — Firewall filtering assessment, isolated lab only.

Targets must be in LAB_ALLOWLIST (stricter than the scan allowlist).

* `raw` mode (root/Admin + Npcap + Scapy): sends SYN, ACK, FIN, NULL and XMAS
  probes to a small port set and infers stateful vs stateless filtering.
* `connect` mode (no privileges): TCP connect() reachability matrix that
  separates *closed* (RST → host reachable, nothing listening) from *filtered*
  (silently dropped → a firewall rule) per port.
"""
from __future__ import annotations

import time

from app.core.scope import ensure_in_scope
from app.services.network_discovery.service import capabilities
from app.services.port_scanner.service import tcp_probe
from app.services.security_audit.headers import grade_for

MAX_PORTS = 32


def _raw_probe(host: str, port: int, flags: str, timeout: float) -> str:
    from scapy.all import IP, TCP, sr1  # type: ignore

    resp = sr1(IP(dst=host) / TCP(dport=port, flags=flags), timeout=timeout, verbose=False)
    if resp is None:
        return "no-response"
    if resp.haslayer("ICMP"):
        return "icmp-unreachable"
    tcp = resp.getlayer("TCP")
    if tcp is None:
        return "other"
    f = str(tcp.flags)
    if "S" in f and "A" in f:
        return "syn-ack"
    if "R" in f:
        return "rst"
    return f


def interpret(row: dict) -> str:
    syn, ack = row.get("S"), row.get("A")
    if syn == "syn-ack":
        return "open (allowed)"
    if ack == "rst" and syn in ("no-response", "icmp-unreachable"):
        return "filtered by stateless rule (ACK passes, SYN dropped)"
    if ack in ("no-response", "icmp-unreachable") and syn in ("no-response", "icmp-unreachable"):
        return "filtered (stateful firewall drops unsolicited packets)"
    if syn == "rst":
        return "closed (reachable, no listener)"
    return "inconclusive"


def assess(host: str, ports: list[int], mode: str = "auto", timeout: float = 1.5) -> dict:
    ensure_in_scope(host, lab=True)
    ports = ports[:MAX_PORTS]
    caps = capabilities()
    if mode == "auto":
        mode = "raw" if caps["arp_broadcast"] else "connect"
    if mode == "raw" and not caps["arp_broadcast"]:
        raise PermissionError("Raw probe mode needs root/Administrator and Scapy (+Npcap on Windows). Use mode=connect.")
    rows = []
    for p in ports:
        if mode == "raw":
            row = {"port": p}
            for flag in ("S", "A", "F", "", "FPU"):
                row[flag or "NULL"] = _raw_probe(host, p, flag, timeout)
                time.sleep(0.05)
            row["verdict"] = interpret(row)
        else:
            state = tcp_probe(host, p, timeout)
            row = {"port": p, "connect": state, "verdict": {
                "open": "open (allowed)", "closed": "closed (reachable, no listener)",
                "filtered": "filtered (dropped silently — firewall rule)"}[state]}
        rows.append(row)
        time.sleep(0.05)

    findings = []
    filtered = [r["port"] for r in rows if "filtered" in r["verdict"]]
    open_ = [r["port"] for r in rows if r["verdict"].startswith("open")]
    stateless = [r["port"] for r in rows if "stateless" in r["verdict"]]
    if stateless:
        findings.append({"title": "Stateless filtering detected", "severity": "medium",
                         "detail": f"ACK probes pass on ports {stateless}: rules are not connection-aware.",
                         "remediation": "Use a stateful firewall (conntrack / established,related) on this boundary."})
    if not filtered:
        findings.append({"title": "No filtering observed", "severity": "high",
                         "detail": "Every probed port answered (open or RST): no firewall drops packets on this path.",
                         "remediation": "Apply a default-deny inbound policy and allow only required services."})
    for p in open_:
        if p in (23, 21, 445, 3389, 5900, 6379):
            findings.append({"title": f"Risky service reachable through the firewall: {p}", "severity": "high",
                             "detail": "Cleartext or frequently exploited service allowed.",
                             "remediation": "Restrict this port to management networks or a VPN."})
    weights = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}
    score = max(0.0, 100.0 - sum(weights[f["severity"]] for f in findings))
    return {"score": score, "grade": grade_for(score), "findings": findings,
            "details": {"mode": mode, "rows": rows, "privileged": caps["privileged"],
                        "summary": {"open": open_, "filtered": filtered}}}
