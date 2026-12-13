from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select

from app.api.deps import DB, Admin, LiveOnly, Mode, Operator, Reader, audit
from app.core.config import get_settings
from app.models import ARPEvent, DNSEvent, SyslogMessage, TrafficSample
from app.schemas import SyslogIn
from app.services.network_discovery.service import capabilities
from app.services.syslog.server import processor
from app.services.traffic_monitor import capture
from app.services.traffic_monitor.pipeline import pipelines

router = APIRouter(prefix="/traffic", tags=["traffic"])


@router.get("/stats")
def stats(db: DB, mode: Mode, _: Reader):
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    dns_total = db.scalar(select(func.count(DNSEvent.id)).where(DNSEvent.origin == mode, DNSEvent.ts >= since)) or 0
    dns_susp = db.scalar(select(func.count(DNSEvent.id)).where(DNSEvent.origin == mode, DNSEvent.ts >= since,
                                                             DNSEvent.suspicious.is_(True))) or 0
    top = db.execute(select(DNSEvent.query, func.count(DNSEvent.id).label("n")).where(DNSEvent.origin == mode, DNSEvent.ts >= since)
                     .group_by(DNSEvent.query).order_by(func.count(DNSEvent.id).desc()).limit(8)).all()
    samples = db.scalars(select(TrafficSample).where(TrafficSample.origin == mode, TrafficSample.ts >= since)).all()
    proto = Counter()
    for s in samples:
        proto.update(s.protocols or {})
    p = pipelines[mode]
    return {"origin": mode, "latest": p.latest if p.latest.get("ts") else None,
            "protocols_1h": dict(proto), "dns": {"queries_1h": dns_total, "suspicious_1h": dns_susp,
                                                  "top": [{"query": q, "count": n} for q, n in top]},
            "arp_table_size": len(p.arp.table), "packets_processed": p.total_packets,
            "source": "demo simulator (synthetic packets)" if mode == "demo" else "sensor agent / local capture"}


@router.get("/samples")
def samples(db: DB, mode: Mode, _: Reader, minutes: int = 60):
    since = datetime.now(timezone.utc) - timedelta(minutes=min(minutes, 24 * 60))
    rows = db.scalars(select(TrafficSample).where(TrafficSample.origin == mode, TrafficSample.ts >= since).order_by(TrafficSample.ts))
    return [{"ts": s.ts, "pps": s.pps, "bps": s.bps, "protocols": s.protocols, "top_talkers": s.top_talkers,
             "anomaly_score": s.anomaly_score} for s in rows]


@router.get("/dns")
def dns(db: DB, mode: Mode, _: Reader, suspicious: bool = False, limit: int = 200):
    stmt = select(DNSEvent).where(DNSEvent.origin == mode)
    if suspicious:
        stmt = stmt.where(DNSEvent.suspicious.is_(True))
    return [{"id": d.id, "ts": d.ts, "client_ip": d.client_ip, "query": d.query, "qtype": d.qtype,
             "suspicious": d.suspicious, "reason": d.reason} for d in db.scalars(stmt.order_by(DNSEvent.ts.desc()).limit(limit))]


@router.get("/arp")
def arp(db: DB, mode: Mode, _: Reader, limit: int = 100):
    rows = db.scalars(select(ARPEvent).where(ARPEvent.origin == mode).order_by(ARPEvent.ts.desc()).limit(limit))
    table = [{"ip": ip, "mac": mac} for ip, mac in sorted(pipelines[mode].arp.table.items())]
    return {"events": [{"id": r.id, "ts": r.ts, "ip": r.ip, "mac": r.mac, "previous_mac": r.previous_mac, "op": r.op,
                        "suspicious": r.suspicious, "reason": r.reason} for r in rows], "table": table}


@router.get("/syslog")
def syslog(db: DB, mode: Mode, _: Reader, limit: int = 200, rule: str | None = None):
    stmt = select(SyslogMessage).where(SyslogMessage.origin == mode)
    if rule:
        stmt = stmt.where(SyslogMessage.matched_rule == rule)
    return [{"id": m.id, "ts": m.ts, "host": m.host, "severity": m.severity, "message": m.message, "rule": m.matched_rule}
            for m in db.scalars(stmt.order_by(SyslogMessage.ts.desc()).limit(limit))]


@router.post("/syslog", status_code=201)
def ingest_syslog(body: SyslogIn, db: DB, _live: LiveOnly, user: Operator):
    row = processor.process(body.host, body.message, "live")
    return {"id": row.id, "rule": row.matched_rule}


@router.get("/capture")
def capture_status(_: Reader):
    s = get_settings()
    return {"capabilities": capabilities(), "interfaces": capture.list_interfaces(), "enabled": s.capture_enabled,
            "active": capture._sniffer is not None,
            "requirements": {
                "linux": "Run the backend or sensor as root, or: sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))",
                "windows": "Install Npcap (WinPcap API-compatible mode) and start the sensor from an Administrator terminal.",
                "macos": "Run with sudo (BPF devices).",
                "docker": "Docker Desktop containers cannot see host interfaces — run sensor/nexus_sensor.py natively."}}


@router.post("/capture/start")
def capture_start(db: DB, _live: LiveOnly, user: Admin, request: Request, interface: str | None = None):
    res = capture.start_capture(pipelines["live"], interface)
    audit(db, user, "capture.start", interface or "default", res, request)
    if not res["started"]:
        raise HTTPException(412, res["reason"])
    return res


@router.post("/capture/stop")
def capture_stop(db: DB, user: Admin, request: Request):
    capture.stop_capture()
    audit(db, user, "capture.stop", request=request)
    return {"active": False}
