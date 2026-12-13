"""Asset inventory: persists discovery / port-scan results and raises events."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.models import Asset, AssetHistory, AssetLink, NetworkScan, Port, Service
from app.services.events import emit_alert
from app.services.network_discovery.service import discover, guess_device_type
from app.services.port_scanner.service import scan_host
from app.websocket.manager import manager


def _now() -> datetime:
    return datetime.now(timezone.utc)


def asset_to_dict(a: Asset, detail: bool = False) -> dict:
    d = {
        "id": a.id, "ip": a.ip, "mac": a.mac, "hostname": a.hostname, "label": a.label,
        "device_type": a.device_type, "vendor": a.vendor, "os_guess": a.os_guess, "status": a.status,
        "risk_score": a.risk_score, "is_authorized": a.is_authorized, "first_seen": a.first_seen,
        "last_seen": a.last_seen, "parent_id": a.parent_id, "origin": a.origin,
        "open_ports": sorted(p.port for p in a.ports if p.state.startswith("open")),
        "services": [
            {"port": p.port, "protocol": p.protocol, "state": p.state,
             "name": p.service.name if p.service else None,
             "product": p.service.product if p.service else None,
             "version": p.service.version if p.service else None,
             "banner": (p.service.banner if (p.service and detail) else None)}
            for p in sorted(a.ports, key=lambda x: x.port) if p.state.startswith("open")
        ],
    }
    if detail:
        d["interfaces"] = [{"name": i.name, "ip": i.ip, "mac": i.mac, "is_up": i.is_up} for i in a.interfaces]
        d["notes"] = a.notes
    return d


def upsert_asset(db: Session, origin: str, ip: str, **fields) -> tuple[Asset, bool]:
    asset = db.scalar(select(Asset).where(Asset.origin == origin, Asset.ip == ip))
    created = asset is None
    if created:
        asset = Asset(origin=origin, ip=ip, status="normal", first_seen=_now())
        db.add(asset)
    for k, v in fields.items():
        if v is not None:
            setattr(asset, k, v)
    asset.last_seen = _now()
    db.flush()
    if created:
        db.add(AssetHistory(asset_id=asset.id, event="discovered", details={k: v for k, v in fields.items() if v}))
    return asset, created


def _gateway_for(db: Session, origin: str, ip: str) -> Asset | None:
    prefix = ip.rsplit(".", 1)[0]
    return db.scalar(select(Asset).where(Asset.origin == origin, Asset.ip == f"{prefix}.1"))


def run_discovery_job(scan_id: int) -> None:
    db = SessionLocal()
    try:
        scan = db.get(NetworkScan, scan_id)
        scan.status = "running"
        db.commit()
        manager.publish("scans", "started", {"id": scan.id, "kind": scan.kind}, scan.origin)
        baseline_exists = db.scalar(select(Asset.id).where(Asset.origin == scan.origin).limit(1)) is not None
        hosts = discover(scan.target, tuple(scan.params.get("methods", ["ping", "tcp", "arp"])))
        new_ips = []
        for h in hosts:
            asset, created = upsert_asset(db, scan.origin, h.ip, mac=h.mac, hostname=h.hostname, vendor=h.vendor)
            if created:
                asset.device_type = "router" if h.ip.endswith(".1") else guess_device_type(h.hostname, h.vendor, [])
                asset.is_authorized = not baseline_exists  # first sweep defines the baseline inventory
                new_ips.append(h.ip)
        db.flush()
        for ip in new_ips:
            asset = db.scalar(select(Asset).where(Asset.origin == scan.origin, Asset.ip == ip))
            gw = _gateway_for(db, scan.origin, ip)
            if gw and gw.id != asset.id:
                asset.parent_id = gw.id
                if not db.scalar(select(AssetLink).where(AssetLink.source_id == gw.id, AssetLink.target_id == asset.id)):
                    db.add(AssetLink(origin=scan.origin, source_id=gw.id, target_id=asset.id, kind="ethernet"))
        db.commit()
        if baseline_exists:
            for ip in new_ips:
                asset = db.scalar(select(Asset).where(Asset.origin == scan.origin, Asset.ip == ip))
                emit_alert(db, origin=scan.origin, module="discovery", event_type="new_device", severity="medium",
                           title=f"Unknown device appeared: {ip}",
                           description=f"Device {ip} (MAC {asset.mac or 'unknown'}) is not in the baseline inventory.",
                           asset_id=asset.id, src_ip=ip, indicator=asset.mac)
        scan.hosts_found = len(hosts)
        scan.result = {"hosts": [h.__dict__ for h in hosts], "new": new_ips}
        scan.status = "completed"
        scan.finished_at = _now()
        db.commit()
        manager.publish("scans", "completed", {"id": scan.id, "hosts_found": len(hosts)}, scan.origin)
        manager.publish("topology", "changed", {"reason": "discovery"}, scan.origin)
    except Exception as exc:
        db.rollback()
        scan = db.get(NetworkScan, scan_id)
        scan.status, scan.error, scan.finished_at = "failed", str(exc), _now()
        db.commit()
        manager.publish("scans", "failed", {"id": scan_id, "error": str(exc)}, scan.origin)
    finally:
        db.close()


def run_port_scan_job(scan_id: int) -> None:
    db = SessionLocal()
    try:
        scan = db.get(NetworkScan, scan_id)
        scan.status = "running"
        db.commit()
        params = scan.params
        ports = params["ports"]
        protocol = params.get("protocol", "tcp")

        def progress(done, total):
            manager.publish("scans", "progress", {"id": scan_id, "done": done, "total": total}, scan.origin)

        report = scan_host(scan.target, ports, protocol=protocol, grab_banners=params.get("banners", True),
                           progress=progress)
        asset, _ = upsert_asset(db, scan.origin, scan.target)
        seen = set()
        for r in report.results:
            if not r.state.startswith("open"):
                continue
            seen.add((r.port, r.protocol))
            port = db.scalar(select(Port).where(Port.asset_id == asset.id, Port.port == r.port,
                                                Port.protocol == r.protocol))
            if not port:
                port = Port(asset_id=asset.id, port=r.port, protocol=r.protocol)
                db.add(port)
                db.flush()
                db.add(AssetHistory(asset_id=asset.id, event="port_opened", details={"port": r.port, "proto": r.protocol}))
            port.state, port.last_seen = r.state, _now()
            if port.service is None:
                port.service = Service(name=r.service)
            port.service.name, port.service.product = r.service, r.product
            port.service.version, port.service.banner = r.version, r.banner
        for p in list(asset.ports):
            if p.protocol == protocol and p.port in ports and (p.port, p.protocol) not in seen and p.state != "closed":
                p.state = "closed"
                db.add(AssetHistory(asset_id=asset.id, event="port_closed", details={"port": p.port}))
        if asset.device_type == "unknown":
            asset.device_type = guess_device_type(asset.hostname, asset.vendor, [p.port for p in asset.ports])
        scan.hosts_found = 1
        scan.result = {"duration_s": report.duration_s, "scanned": len(ports),
                       "open": [r.__dict__ for r in report.open_ports]}
        scan.status, scan.finished_at = "completed", _now()
        db.commit()
        manager.publish("scans", "completed", {"id": scan.id, "open": len(report.open_ports)}, scan.origin)
    except Exception as exc:
        db.rollback()
        scan = db.get(NetworkScan, scan_id)
        scan.status, scan.error, scan.finished_at = "failed", str(exc), _now()
        db.commit()
        manager.publish("scans", "failed", {"id": scan_id, "error": str(exc)}, scan.origin)
    finally:
        db.close()
