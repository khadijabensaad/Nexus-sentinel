"""Risk scoring for assets and the whole network.

Asset risk (0-100) = open alert pressure + exposed risky services + incident
membership + authorization status. Global risk is the asset-criticality-weighted
mean, pushed up by the worst open incident. The score is explainable: every
contribution is returned in `factors`.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, Incident, SecurityAlert
from app.models.security import SEVERITY_WEIGHT

RISKY_PORTS = {21: "FTP (cleartext)", 23: "Telnet (cleartext)", 445: "SMB", 3389: "RDP", 5900: "VNC",
               1433: "MSSQL", 3306: "MySQL", 6379: "Redis (often unauthenticated)", 27017: "MongoDB", 161: "SNMP"}
CRITICALITY = {"router": 1.5, "firewall": 1.6, "server": 1.4, "switch": 1.2, "cloud": 1.2, "vm": 1.0,
               "computer": 1.0, "iot": 0.9, "unknown": 1.0}
OPEN = ("open", "investigating", "contained")


def asset_risk(db: Session, asset: Asset, since_hours: int = 24) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=since_hours)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.asset_id == asset.id,
                                                    SecurityAlert.last_seen >= since)).all()
    factors = []
    alert_pts = min(45, sum(5 * SEVERITY_WEIGHT[a.severity] + min(a.count, 5) for a in alerts))
    if alert_pts:
        factors.append({"factor": f"{len(alerts)} alert(s) in the last {since_hours} h", "points": alert_pts})
    risky = [RISKY_PORTS[p.port] for p in asset.ports if p.state == "open" and p.port in RISKY_PORTS]
    svc_pts = min(20, 6 * len(risky))
    if svc_pts:
        factors.append({"factor": f"Exposed risky services: {', '.join(risky)}", "points": svc_pts})
    incs = [i for i in db.scalars(select(Incident).where(Incident.status.in_(OPEN), Incident.origin == asset.origin))
            if asset in i.assets]
    inc_pts = min(25, sum(6 * SEVERITY_WEIGHT[i.severity] for i in incs))
    if inc_pts:
        factors.append({"factor": f"Part of {len(incs)} open incident(s)", "points": inc_pts})
    if not asset.is_authorized:
        factors.append({"factor": "Device not in the authorized inventory", "points": 15})
    score = min(100.0, float(sum(f["points"] for f in factors)))
    return {"score": round(score, 1), "factors": factors}


def status_from_score(score: float, current: str) -> str:
    if current == "offline":
        return "offline"
    if score >= 60:
        return "critical"
    if score >= 25:
        return "suspicious"
    return "normal"


def refresh_asset_risks(db: Session, origin: str) -> None:
    for asset in db.scalars(select(Asset).where(Asset.origin == origin)):
        r = asset_risk(db, asset)
        asset.risk_score = r["score"]
        if asset.status != "unknown" or r["score"] > 0:
            asset.status = status_from_score(r["score"], asset.status)
    db.commit()


def global_risk(db: Session, origin: str) -> dict:
    assets = db.scalars(select(Asset).where(Asset.origin == origin)).all()
    if not assets:
        return {"score": 0.0, "explanation": "No assets discovered yet.", "factors": []}
    weights = [CRITICALITY.get(a.device_type, 1.0) for a in assets]
    weighted = sum(a.risk_score * w for a, w in zip(assets, weights)) / sum(weights)
    worst = db.scalars(select(Incident).where(Incident.origin == origin, Incident.status.in_(OPEN))
                       .order_by(Incident.risk_score.desc()).limit(1)).first()
    worst_pts = (worst.risk_score * 0.35) if worst else 0
    top = sorted(assets, key=lambda a: -a.risk_score)[:3]
    score = round(min(100.0, weighted * 1.6 + worst_pts), 1)
    factors = [{"factor": "Criticality-weighted mean asset risk", "points": round(weighted * 1.6, 1)}]
    if worst:
        factors.append({"factor": f"Worst open incident {worst.ref} ({worst.severity})", "points": round(worst_pts, 1)})
    return {
        "score": score,
        "explanation": "Higher is worse. 0-24 low, 25-49 moderate, 50-74 high, 75-100 critical.",
        "factors": factors,
        "top_assets": [{"id": a.id, "ip": a.ip, "label": a.label or a.hostname, "risk": a.risk_score} for a in top],
    }
