from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import or_, select

from app.api.deps import DB, LiveOnly, Mode, Operator, Reader, audit
from app.core.scope import RateLimitError, ScopeError, ensure_in_scope, expand_targets, parse_ports, scan_limiter
from app.models import Asset, AssetHistory, NetworkScan, SecurityAlert
from app.schemas import AssetUpdate, DiscoveryIn, PortScanIn
from app.services import jobs
from app.services.events import alert_to_dict
from app.services.network_discovery.inventory import asset_to_dict, run_discovery_job, run_port_scan_job
from app.services.network_discovery.service import capabilities
from app.services.reporting.service import build_csv
from app.services.risk_engine.engine import asset_risk

router = APIRouter(tags=["assets"])

SORTABLE = {"ip": Asset.ip, "last_seen": Asset.last_seen, "risk": Asset.risk_score, "type": Asset.device_type,
            "hostname": Asset.hostname, "status": Asset.status}


@router.get("/assets")
def list_assets(db: DB, mode: Mode, _: Reader, q: str | None = None, device_type: str | None = None,
                status: str | None = None, sort: str = "risk", order: str = "desc"):
    stmt = select(Asset).where(Asset.origin == mode)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Asset.ip.ilike(like), Asset.hostname.ilike(like), Asset.label.ilike(like),
                              Asset.mac.ilike(like), Asset.vendor.ilike(like)))
    if device_type:
        stmt = stmt.where(Asset.device_type.in_(device_type.split(",")))
    if status:
        stmt = stmt.where(Asset.status.in_(status.split(",")))
    col = SORTABLE.get(sort, Asset.risk_score)
    stmt = stmt.order_by(col.desc() if order == "desc" else col.asc())
    return [asset_to_dict(a) for a in db.scalars(stmt)]


@router.get("/assets/export.csv")
def export_assets(db: DB, mode: Mode, _: Reader):
    return Response(build_csv(db, "assets", mode), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="nexus-assets-{mode}.csv"'})


@router.get("/assets/{asset_id}")
def get_asset(asset_id: int, db: DB, mode: Mode, _: Reader):
    a = db.get(Asset, asset_id)
    if not a or a.origin != mode:
        raise HTTPException(404, "Asset not found in the current mode.")
    d = asset_to_dict(a, detail=True)
    d["risk"] = asset_risk(db, a)
    d["history"] = [{"ts": h.ts, "event": h.event, "details": h.details} for h in
                    db.scalars(select(AssetHistory).where(AssetHistory.asset_id == a.id).order_by(AssetHistory.ts.desc()).limit(50))]
    d["alerts"] = [alert_to_dict(x) for x in db.scalars(select(SecurityAlert).where(SecurityAlert.asset_id == a.id)
                                                       .order_by(SecurityAlert.last_seen.desc()).limit(20))]
    return d


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: int, body: AssetUpdate, db: DB, mode: Mode, user: Operator, request: Request):
    a = db.get(Asset, asset_id)
    if not a or a.origin != mode:
        raise HTTPException(404, "Asset not found in the current mode.")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(a, k, v)
    db.add(AssetHistory(asset_id=a.id, event="updated", details={**changes, "by": user.email}))
    db.commit()
    audit(db, user, "asset.update", a.ip, changes, request)
    return asset_to_dict(a, detail=True)


# ------------------------------------------------------------------ discovery
def scan_to_dict(s: NetworkScan) -> dict:
    return {"id": s.id, "kind": s.kind, "target": s.target, "status": s.status, "started_at": s.started_at,
            "finished_at": s.finished_at, "hosts_found": s.hosts_found, "error": s.error, "params": s.params,
            "result": s.result, "origin": s.origin, "requested_by": s.requested_by}


@router.get("/discovery/capabilities")
def discovery_caps(_: Reader):
    return capabilities()


@router.get("/discovery/scans")
def list_scans(db: DB, mode: Mode, _: Reader, limit: int = 50):
    return [scan_to_dict(s) for s in db.scalars(select(NetworkScan).where(NetworkScan.origin == mode)
                                                .order_by(NetworkScan.started_at.desc()).limit(limit))]


@router.get("/discovery/scans/{scan_id}")
def get_scan(scan_id: int, db: DB, _: Reader):
    s = db.get(NetworkScan, scan_id)
    if not s:
        raise HTTPException(404, "Scan not found.")
    return scan_to_dict(s)


@router.post("/discovery/scans", status_code=202)
def start_discovery(body: DiscoveryIn, db: DB, _live: LiveOnly, user: Operator, request: Request):
    try:
        hosts = expand_targets(body.target)
        scan_limiter().hit(user.email)
    except ScopeError as exc:
        audit(db, user, "scan.refused", body.target, {"reason": str(exc)}, request)
        raise HTTPException(403, str(exc))
    except RateLimitError as exc:
        raise HTTPException(429, str(exc))
    s = NetworkScan(origin="live", kind="discovery", target=body.target, params={"methods": body.methods},
                    status="queued", requested_by=user.email)
    db.add(s)
    db.commit()
    audit(db, user, "scan.discovery", body.target, {"hosts": len(hosts)}, request)
    jobs.submit("discovery", run_discovery_job, s.id)
    return scan_to_dict(s)


@router.post("/discovery/portscan", status_code=202)
def start_portscan(body: PortScanIn, db: DB, _live: LiveOnly, user: Operator, request: Request):
    try:
        ensure_in_scope(body.target)
        ports = parse_ports(body.ports)
        scan_limiter().hit(user.email)
    except ScopeError as exc:
        audit(db, user, "scan.refused", body.target, {"reason": str(exc)}, request)
        raise HTTPException(403, str(exc))
    except RateLimitError as exc:
        raise HTTPException(429, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    s = NetworkScan(origin="live", kind=f"port_scan_{body.protocol}", target=body.target,
                    params={"ports": ports, "protocol": body.protocol, "banners": body.banners, "spec": body.ports},
                    status="queued", requested_by=user.email)
    db.add(s)
    db.commit()
    audit(db, user, "scan.ports", body.target, {"ports": body.ports, "protocol": body.protocol}, request)
    jobs.submit("portscan", run_port_scan_job, s.id)
    return scan_to_dict(s)
