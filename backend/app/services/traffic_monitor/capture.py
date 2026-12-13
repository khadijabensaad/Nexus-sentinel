"""Optional in-process packet capture (Scapy). Requires privileges.

Linux/macOS : run the backend as root, or grant CAP_NET_RAW,CAP_NET_ADMIN to python.
Windows     : install Npcap (https://npcap.com) and run from an Administrator shell.
Docker      : containers on Docker Desktop cannot see the host's interfaces —
              use the native sensor agent (`sensor/`) instead.
"""
from __future__ import annotations

import time

from app.core.logging import get_logger, log
from app.services.network_discovery.service import capabilities

logger = get_logger("capture")
_sniffer = None


def packet_to_summary(pkt) -> dict | None:
    """Convert a Scapy packet into the pipeline's summary dict (no payload kept)."""
    from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP  # type: ignore

    s: dict = {"ts": float(getattr(pkt, "time", time.time())), "length": len(pkt)}
    if pkt.haslayer(ARP):
        a = pkt[ARP]
        s.update(proto="ARP", src=a.psrc, dst=a.pdst,
                 arp={"op": "request" if a.op == 1 else "reply", "psrc": a.psrc, "hwsrc": a.hwsrc, "pdst": a.pdst})
        return s
    ip = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
    if ip is None:
        return None
    s.update(src=ip.src, dst=ip.dst)
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        s.update(proto="TCP", sport=int(t.sport), dport=int(t.dport), flags=str(t.flags))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        s.update(proto="UDP", sport=int(u.sport), dport=int(u.dport))
    elif pkt.haslayer(ICMP):
        s.update(proto="ICMP")
    else:
        s.update(proto="OTHER")
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        d = pkt[DNS]
        q = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
        s["dns"] = {"query": q, "qtype": str(pkt[DNSQR].qtype), "is_response": bool(d.qr)}
    return s


def start_capture(pipeline, interface: str | None = None) -> dict:
    global _sniffer
    caps = capabilities()
    if not caps["arp_broadcast"]:
        return {"started": False, "reason": caps["notes"]}
    from scapy.all import AsyncSniffer  # type: ignore

    def _cb(pkt):
        summ = packet_to_summary(pkt)
        if summ:
            pipeline.ingest([summ])

    _sniffer = AsyncSniffer(iface=interface, prn=_cb, store=False, filter="arp or ip or ip6")
    _sniffer.start()
    log(logger, "packet capture started", interface=interface or "default")
    return {"started": True, "interface": interface or "default"}


def stop_capture() -> None:
    global _sniffer
    if _sniffer is not None:
        _sniffer.stop()
        _sniffer = None


def list_interfaces() -> list[str]:
    try:
        from scapy.all import get_if_list  # type: ignore

        return list(get_if_list())
    except Exception:
        return []
