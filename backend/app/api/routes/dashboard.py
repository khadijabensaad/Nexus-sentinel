from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select

from app.api.deps import DB, Mode, Reader
from app.models import AIPrediction, Asset, AssetLink, Incident, SecurityAlert, TrafficSample
from app.services.events import alert_to_dict
from app.services.network_discovery.inventory import asset_to_dict
from app.services.risk_engine.engine import asset_risk, global_risk
from app.services.traffic_monitor.pipeline import pipelines

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard/overview")
def overview(db: DB, mode: Mode, _: Reader):
    now = datetime.now(timezone.utc)
    day = now - timedelta(hours=24)
    assets = db.scalars(select(Asset).where(Asset.origin == mode)).all()
    status_counts = Counter(a.status for a in assets)
    alerts_24h = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == mode, SecurityAlert.last_seen >= day)).all()
    active_alerts = [a for a in alerts_24h if not a.acknowledged and a.severity in ("medium", "high", "critical")]
    prev = db.scalar(select(func.count(SecurityAlert.id)).where(
        SecurityAlert.origin == mode, SecurityAlert.ts >= day - timedelta(hours=24), SecurityAlert.ts < day)) or 0
    samples = db.scalars(select(TrafficSample).where(TrafficSample.origin == mode, TrafficSample.ts >= now - timedelta(minutes=60))
                         .order_by(TrafficSample.ts)).all()
    preds = db.scalars(select(AIPrediction).where(AIPrediction.origin == mode, AIPrediction.is_anomaly.is_(True),
                                                  AIPrediction.ts >= now - timedelta(minutes=60))).all()
    latest = pipelines[mode].latest if pipelines[mode].latest.get("ts") else (
        {"pps": samples[-1].pps, "bps": samples[-1].bps, "protocols": samples[-1].protocols, "ts": samples[-1].ts} if samples else None)
    online = [a for a in assets if a.status != "offline"]
    open_incs = db.scalars(select(Incident).where(Incident.origin == mode, Incident.status.in_(("open", "investigating", "contained")))).all()
    recent = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == mode).order_by(SecurityAlert.last_seen.desc()).limit(8)).all()
    bps_series = [s.bps for s in samples]
    first_half = sum(bps_series[: len(bps_series) // 2]) / max(1, len(bps_series) // 2)
    second_half = sum(bps_series[len(bps_series) // 2:]) / max(1, len(bps_series) - len(bps_series) // 2)
    return {
        "origin": mode, "generated_at": now,
        "assets": {"total": len(assets), "by_status": dict(status_counts), "by_type": dict(Counter(a.device_type for a in assets)),
                   "unauthorized": sum(1 for a in assets if not a.is_authorized)},
        "alerts": {"active": len(active_alerts), "last_24h": len(alerts_24h), "previous_24h": prev,
                   "hourly": [sum(1 for a in alerts_24h if 0 <= (now - (a.ts if a.ts.tzinfo else a.ts.replace(tzinfo=timezone.utc))).total_seconds() // 3600 == 23 - h)
                              for h in range(24)],
                   "by_severity": dict(Counter(a.severity for a in alerts_24h))},
        "risk": global_risk(db, mode),
        "traffic": {"latest": latest, "trend_pct": round(100 * (second_half - first_half) / first_half, 1) if first_half else None,
                    "series": [{"ts": s.ts, "pps": s.pps, "bps": s.bps, "anomaly": s.anomaly_score is not None and s.anomaly_score > 0.5} for s in samples],
                    "anomaly_points": [{"ts": p.ts, "host_ip": p.host_ip, "score": p.score} for p in preds]},
        "availability": {"online": len(online), "total": len(assets),
                         "pct": round(100 * len(online) / len(assets), 1) if assets else None},
        "incidents": {"open": len(open_incs), "by_severity": dict(Counter(i.severity for i in open_incs))},
        "threat_distribution": [{"type": k, "count": v} for k, v in Counter(a.event_type for a in alerts_24h).most_common(8)],
        "recent_events": [alert_to_dict(a) for a in recent],
    }


@router.get("/topology")
def topology(db: DB, mode: Mode, _: Reader):
    assets = db.scalars(select(Asset).where(Asset.origin == mode)).all()
    links = db.scalars(select(AssetLink).where(AssetLink.origin == mode)).all()
    ids = {a.id for a in assets}
    alert_counts = Counter(r for r in db.scalars(select(SecurityAlert.asset_id).where(
        SecurityAlert.origin == mode, SecurityAlert.asset_id.is_not(None),
        SecurityAlert.last_seen >= datetime.now(timezone.utc) - timedelta(hours=24))))
    nodes = []
    for a in assets:
        d = asset_to_dict(a)
        d["alerts_24h"] = alert_counts.get(a.id, 0)
        nodes.append(d)
    return {"origin": mode, "generated_at": datetime.now(timezone.utc), "nodes": nodes,
            "links": [{"id": l.id, "source": l.source_id, "target": l.target_id, "kind": l.kind, "bandwidth_mbps": l.bandwidth_mbps}
                      for l in links if l.source_id in ids and l.target_id in ids],
            "empty_reason": None if assets else ("No assets discovered yet. Run a discovery scan in Asset Discovery."
                                                 if mode == "live" else "Demo data not seeded.")}


@router.get("/topology/node/{asset_id}")
def topology_node(asset_id: int, db: DB, mode: Mode, _: Reader):
    a = db.get(Asset, asset_id)
    if not a or a.origin != mode:
        raise HTTPException(404, "Asset not found in the current mode.")
    d = asset_to_dict(a, detail=True)
    d["risk"] = asset_risk(db, a)
    d["recent_alerts"] = [alert_to_dict(x) for x in db.scalars(select(SecurityAlert).where(SecurityAlert.asset_id == a.id)
                                                                  .order_by(SecurityAlert.last_seen.desc()).limit(5))]
    return d
