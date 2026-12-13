"""Traffic pipeline: one per origin (demo / live).

Packet summaries (from the native sensor, the in-process capture, or the demo
simulator) are ingested here. The pipeline:
  * builds 5-second TrafficSamples (pps, bps, protocol mix, top talkers),
  * builds 60-second per-host TrafficEvents (the AI feature windows),
  * feeds the SYN-flood, DNS and ARP detectors and raises alerts.

Packet summary schema (dict):
  ts float epoch, src, dst, sport, dport, proto (TCP|UDP|ICMP|ARP|OTHER),
  length int, flags str (TCP: S, SA, A, F, R, PA...),
  dns {query, qtype, is_response}  (optional)
  arp {op: request|reply, psrc, hwsrc, pdst} (optional)
"""
from __future__ import annotations

import ipaddress
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

from sqlalchemy import select

from app.database.session import SessionLocal
from app.models import ARPEvent, Asset, DNSEvent, TrafficEvent, TrafficSample
from app.services.arp_monitor.monitor import ARPMonitor
from app.services.dns_monitor.analyzer import DNSAnalyzer, base_domain
from app.services.events import emit_alert
from app.services.syn_detector.detector import SynFloodDetector
from app.websocket.manager import manager


def _is_local(ip: str | None) -> bool:
    try:
        return ip is not None and ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


class _HostWindow:
    __slots__ = ("packets", "bytes", "conns", "syn", "synack", "ack", "dns", "dsts", "dports", "protocols", "durations")

    def __init__(self):
        self.packets = self.bytes = self.conns = self.syn = self.synack = self.ack = self.dns = 0
        self.dsts: set[str] = set()
        self.dports: set[int] = set()
        self.protocols: Counter = Counter()
        self.durations: list[float] = []


class TrafficPipeline:
    def __init__(self, origin: str, sample_s: int = 5, window_s: int = 60):
        self.origin = origin
        self.sample_s, self.window_s = sample_s, window_s
        self._lock = threading.Lock()
        self.syn = SynFloodDetector()
        self.dns = DNSAnalyzer()
        self.arp = ARPMonitor()
        self._reset_sample(time.time())
        self._hosts: dict[str, _HostWindow] = defaultdict(_HostWindow)
        self._window_start = time.time()
        self._dns_rows: list[dict] = []
        self._arp_rows: list[dict] = []
        self._pending_alerts: list[dict] = []
        self._conn_start: dict[tuple, float] = {}
        self.latest: dict = {"pps": 0, "bps": 0, "protocols": {}, "ts": None}
        self.total_packets = 0

    def _reset_sample(self, now: float) -> None:
        self._sample_start = now
        self._s_packets = self._s_bytes = 0
        self._s_proto: Counter = Counter()
        self._s_talkers: Counter = Counter()

    # ------------------------------------------------------------------ ingest
    def ingest(self, packets: list[dict]) -> None:
        with self._lock:
            for p in packets:
                self._ingest_one(p)

    def _ingest_one(self, p: dict) -> None:
        ts = p.get("ts") or time.time()
        length = int(p.get("length", 60))
        proto = p.get("proto", "OTHER")
        src, dst = p.get("src"), p.get("dst")
        self.total_packets += 1
        self._s_packets += 1
        self._s_bytes += length
        label = "DNS" if p.get("dns") else proto
        self._s_proto[label] += 1
        if src:
            self._s_talkers[src] += length

        for host, peer, outbound in ((src, dst, True), (dst, src, False)):
            if not _is_local(host):
                continue
            w = self._hosts[host]
            w.packets += 1
            w.bytes += length
            w.protocols[label] += 1
            if outbound and peer:
                w.dsts.add(peer)
                if p.get("dport"):
                    w.dports.add(int(p["dport"]))
        flags = p.get("flags") or ""
        if proto == "TCP" and src:
            key = (src, p.get("sport"), dst, p.get("dport"))
            if _is_local(src):
                hw = self._hosts[src]
                if flags == "S":
                    hw.syn += 1
                    hw.conns += 1
                    self._conn_start[key] = ts
                elif flags == "A":
                    hw.ack += 1
                elif "F" in flags or "R" in flags:
                    start = self._conn_start.pop(key, None)
                    if start:
                        hw.durations.append(ts - start)
            if flags == "SA" and _is_local(src):
                self._hosts[src].synack += 1
            if flags == "S" and _is_local(dst):
                self._hosts[dst].conns += 1  # accepted (inbound) session
            self.syn.observe(p)

        dns = p.get("dns")
        if dns and not dns.get("is_response") and src:
            if _is_local(src):
                self._hosts[src].dns += 1
            detections = self.dns.analyze(src, dns["query"], ts)
            self._dns_rows.append({"ts": ts, "client_ip": src, "query": dns["query"][:500],
                                   "qtype": dns.get("qtype", "A"),
                                   "suspicious": bool(detections),
                                   "reason": "; ".join(r for _, _, r in detections) or None})
            for etype, sev, reason in detections:
                self._pending_alerts.append(dict(module="dns", event_type=etype, severity=sev,
                                                 title=("DNS tunneling pattern" if etype == "dns_tunneling" else "Suspicious DNS query")
                                                 + f" from {src}", description=f"{reason} Query: {dns['query'][:200]}", src_ip=src,
                                                 # base domain as indicator: random sub-labels must not defeat deduplication
                                                 indicator=base_domain(dns["query"]), ts=ts))
        arp = p.get("arp")
        if arp:
            for d in self.arp.observe(arp["op"], arp["psrc"], arp["hwsrc"], arp.get("pdst"), ts):
                self._arp_rows.append({"ts": ts, "ip": d["ip"], "mac": d["mac"], "previous_mac": d["previous_mac"],
                                       "op": arp["op"], "suspicious": d["type"] == "arp_spoofing", "reason": d["reason"]})
                if d["type"] == "arp_spoofing":
                    self._pending_alerts.append(dict(module="arp", event_type="arp_spoofing", severity=d["severity"],
                                                     title=f"ARP spoofing detected for {d['ip']}", description=d["reason"],
                                                     src_ip=d["ip"], indicator=d["mac"], ts=ts))

    # ------------------------------------------------------------------- flush
    def tick(self, now: float | None = None) -> None:
        """Called every second by the scheduler. Persists due aggregates."""
        now = now or time.time()
        with self._lock:
            sample = None
            if now - self._sample_start > self.sample_s * 3:
                self._reset_sample(now)  # stale window (startup / source pause): don't report a misleading rate
            elif now - self._sample_start >= self.sample_s and self.total_packets == 0:
                self._reset_sample(now)  # no source has ever sent traffic: nothing to report
            elif now - self._sample_start >= self.sample_s:
                dur = max(now - self._sample_start, 1e-6)
                sample = dict(ts=datetime.fromtimestamp(now, timezone.utc), packets=self._s_packets, bytes=self._s_bytes,
                              pps=round(self._s_packets / dur, 2), bps=round(self._s_bytes / dur, 2),
                              protocols=dict(self._s_proto),
                              top_talkers=[{"ip": ip, "bytes": b} for ip, b in self._s_talkers.most_common(5)])
                self._reset_sample(now)
            windows = None
            if now - self._window_start >= self.window_s:
                windows, self._hosts = self._hosts, defaultdict(_HostWindow)
                self._window_start = now
            dns_rows, self._dns_rows = self._dns_rows, []
            arp_rows, self._arp_rows = self._arp_rows, []
            alerts, self._pending_alerts = self._pending_alerts, []
            verdicts = self.syn.evaluate(now)

        if not (sample or windows or dns_rows or arp_rows or alerts or verdicts):
            return
        db = SessionLocal()
        try:
            if sample:
                db.add(TrafficSample(origin=self.origin, **sample))
                self.latest = {**sample, "ts": sample["ts"].isoformat()}
                manager.publish("traffic", "sample", self.latest, self.origin)
            for r in dns_rows[-500:]:
                db.add(DNSEvent(origin=self.origin, ts=datetime.fromtimestamp(r.pop("ts"), timezone.utc), **r))
            for r in arp_rows:
                db.add(ARPEvent(origin=self.origin, ts=datetime.fromtimestamp(r.pop("ts"), timezone.utc), **r))
            db.commit()
            for a in alerts:
                ts = a.pop("ts")
                emit_alert(db, origin=self.origin, ts=datetime.fromtimestamp(ts, timezone.utc), **a)
            for v in verdicts:
                if v.kind == "syn_flood":
                    ip, port = v.target.rsplit(":", 1)
                    emit_alert(db, origin=self.origin, module="traffic", event_type="syn_flood", severity=v.severity,
                               title=f"SYN flood against {v.target}",
                               description=(f"{v.syn_count} SYNs in {v.window_s}s from {v.sources} source(s); "
                                            f"only {v.ratio:.0%} of handshakes completed."),
                               dst_ip=ip, indicator=v.target, data=v.__dict__)
                else:
                    emit_alert(db, origin=self.origin, module="traffic", event_type="port_scan_detected",
                               severity=v.severity, title=f"Port scan from {v.target}",
                               description=f"{v.syn_count} SYN probes across many ports in {v.window_s}s.",
                               src_ip=v.target, data=v.__dict__)
            if windows:
                events = self._persist_windows(db, windows, now)
                from app.services.ai_detection.service import score_traffic_events

                score_traffic_events(db, events)
        finally:
            db.close()

    def _persist_windows(self, db, windows: dict[str, _HostWindow], now: float) -> list[TrafficEvent]:
        ts = datetime.fromtimestamp(now, timezone.utc)
        assets = {a.ip: a.id for a in db.scalars(select(Asset).where(Asset.origin == self.origin))}
        rows = []
        for ip, w in windows.items():
            if w.packets < 3:
                continue
            ev = TrafficEvent(origin=self.origin, ts=ts, window_s=self.window_s, asset_id=assets.get(ip), host_ip=ip,
                              packets=w.packets, bytes=w.bytes, connections=w.conns, syn=w.syn, synack=w.synack,
                              ack=w.ack, dns_queries=w.dns, unique_dsts=len(w.dsts), unique_dst_ports=len(w.dports),
                              avg_duration_s=round(sum(w.durations) / len(w.durations), 3) if w.durations else 0.0,
                              protocols=dict(w.protocols))
            db.add(ev)
            rows.append(ev)
        db.commit()
        return rows

    def stats(self) -> dict:
        return {"latest": self.latest, "total_packets": self.total_packets,
                "dns": {"queries": self.dns.stats["queries"], "suspicious": self.dns.stats["suspicious"],
                        "top_domains": self.dns.top_domains.most_common(10)},
                "arp_table_size": len(self.arp.table)}


pipelines: dict[str, TrafficPipeline] = {"demo": TrafficPipeline("demo"), "live": TrafficPipeline("live")}
