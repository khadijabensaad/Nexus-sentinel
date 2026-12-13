from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import or_, select

from app.api.deps import DB, Admin, Mode, Operator, Reader, audit
from app.core.config import get_settings
from app.models import Asset, AuditLog, Incident, IoC, SecurityAlert
from app.schemas import ModeIn
from app.services.demo.seed import seed_demo
from app.services.demo.simulator import SCENARIOS, simulator
from app.services.honeypot.service import honeypot
from app.services.mode import set_mode
from app.services.network_discovery.service import capabilities
from app.services.traffic_monitor.pipeline import pipelines
from app.websocket.manager import manager

router = APIRouter(tags=["system"])


@router.get("/health", include_in_schema=False)
def health():
    return {"status": "ok"}


@router.get("/system/status")
def status(db: DB, mode: Mode, _: Reader):
    s = get_settings()
    from app.services.ai_detection.service import active_bundle

    bundle = active_bundle(db)
    return {
        "mode": mode, "environment": s.environment, "database": "sqlite" if s.is_sqlite else "postgresql",
        "capabilities": capabilities(), "websocket_clients": manager.client_count,
        "modules": {
            "discovery": {"state": "ready", "detail": "Ping sweep + ARP (allowlisted scope)"},
            "audits": {"state": "ready", "detail": "Headers, TLS, safe dir-enum, password simulation, lab firewall"},
            "traffic": {"state": "running" if (mode == "demo" and simulator.running) or pipelines["live"].total_packets else "idle",
                        "detail": "Demo simulator" if mode == "demo" else "Waiting for sensor / capture"},
            "ai": {"state": "ready" if bundle else "no-model", "detail": bundle["version"] if bundle else "Train a model"},
            "correlation": {"state": "running", "detail": "30-minute window, multi-signal rules"},
            "fim": {"state": "ready", "detail": f"Roots: {s.fim_allowed_roots}"},
            "honeypot": {"state": "running" if honeypot.running else "stopped", "detail": honeypot.status()["isolation"]},
            "syslog": {"state": "running" if s.syslog_enabled else "disabled", "detail": f"udp/{s.syslog_port}"},
        },
        "scope": {"scan_allowlist": s.scan_allowlist.split(","), "lab_allowlist": s.lab_allowlist.split(",")},
        "simulator": {"running": simulator.running, "last_scenario": simulator.last_scenario, "scenarios": SCENARIOS},
    }


@router.post("/system/mode")
def change_mode(body: ModeIn, db: DB, user: Admin, request: Request):
    mode = set_mode(db, body.mode)
    if mode == "demo":
        simulator.start()
    manager.publish("system", "mode", {"mode": mode}, mode)
    audit(db, user, "mode.change", mode, request=request)
    return {"mode": mode}


@router.post("/system/demo/reseed")
def reseed(db: DB, user: Admin, request: Request):
    seed_demo(db, force=True)
    audit(db, user, "demo.reseed", request=request)
    manager.publish("topology", "changed", {"reason": "reseed"}, "demo")
    return {"reseeded": True}


@router.post("/system/demo/scenario/{name}")
def scenario(name: str, mode: Mode, user: Operator):
    if mode != "demo":
        raise HTTPException(409, "Scenarios only run in Demo Mode.")
    try:
        return simulator.trigger(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/system/audit-log")
def audit_log(db: DB, _: Admin, limit: int = 200):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.ts.desc()).limit(min(limit, 1000)))
    return [{"id": r.id, "ts": r.ts, "user": r.user_email, "action": r.action, "resource": r.resource,
             "details": r.details, "client_ip": r.client_ip} for r in rows]


@router.get("/search")
def search(q: str, db: DB, mode: Mode, _: Reader):
    q = q.strip()
    if len(q) < 2:
        return {"assets": [], "incidents": [], "alerts": [], "iocs": []}
    like = f"%{q}%"
    assets = db.scalars(select(Asset).where(Asset.origin == mode, or_(Asset.ip.ilike(like), Asset.hostname.ilike(like),
                                                                      Asset.label.ilike(like), Asset.mac.ilike(like))).limit(8))
    incs = db.scalars(select(Incident).where(Incident.origin == mode, or_(Incident.ref.ilike(like), Incident.title.ilike(like))).limit(6))
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == mode, or_(
        SecurityAlert.title.ilike(like), SecurityAlert.indicator.ilike(like), SecurityAlert.src_ip.ilike(like)))
        .order_by(SecurityAlert.ts.desc()).limit(6))
    iocs = db.scalars(select(IoC).where(IoC.origin == mode, IoC.value.ilike(like)).limit(6))
    return {
        "assets": [{"id": a.id, "ip": a.ip, "label": a.label or a.hostname, "status": a.status} for a in assets],
        "incidents": [{"id": i.id, "ref": i.ref, "title": i.title, "severity": i.severity} for i in incs],
        "alerts": [{"id": a.id, "title": a.title, "severity": a.severity, "ts": a.ts} for a in alerts],
        "iocs": [{"id": i.id, "value": i.value, "type": i.ioc_type, "verdict": i.verdict} for i in iocs],
    }


@router.get("/notifications")
def notifications(db: DB, mode: Mode, _: Reader, limit: int = 20):
    rows = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == mode, SecurityAlert.severity.in_(("high", "critical")))
                      .order_by(SecurityAlert.last_seen.desc()).limit(limit)).all()
    unread = sum(1 for r in rows if not r.acknowledged)
    return {"unread": unread, "items": [{"id": r.id, "title": r.title, "severity": r.severity, "ts": r.last_seen,
                                         "module": r.module, "read": r.acknowledged, "incident_id": r.incident_id} for r in rows]}


@router.post("/notifications/read-all")
def read_all(db: DB, mode: Mode, user: Operator):
    n = 0
    for r in db.scalars(select(SecurityAlert).where(SecurityAlert.origin == mode, SecurityAlert.acknowledged.is_(False),
                                                    SecurityAlert.severity.in_(("high", "critical")))):
        r.acknowledged = True
        n += 1
    db.commit()
    return {"acknowledged": n}
