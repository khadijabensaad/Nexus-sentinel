"""Shared security event bus.

Every module reports findings through `emit_alert`. The bus normalizes the
event, deduplicates it (same fingerprint inside DEDUP_WINDOW → count++), stores
it, sends it to the correlation engine and pushes it to WebSocket clients.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, SecurityAlert
from app.models.security import SEVERITY_WEIGHT
from app.websocket.manager import manager

DEDUP_WINDOW = timedelta(minutes=10)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fingerprint(origin: str, module: str, event_type: str, entity: str | None, indicator: str | None) -> str:
    raw = "|".join([origin, module, event_type, entity or "-", (indicator or "-").lower()])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def alert_to_dict(a: SecurityAlert) -> dict:
    return {
        "id": a.id, "ts": a.ts, "last_seen": a.last_seen, "module": a.module, "event_type": a.event_type,
        "severity": a.severity, "title": a.title, "description": a.description, "asset_id": a.asset_id,
        "src_ip": a.src_ip, "dst_ip": a.dst_ip, "indicator": a.indicator, "count": a.count,
        "incident_id": a.incident_id, "acknowledged": a.acknowledged, "origin": a.origin, "data": a.data,
    }


def asset_for_ip(db: Session, ip: str | None, origin: str) -> Asset | None:
    if not ip:
        return None
    return db.scalar(select(Asset).where(Asset.ip == ip, Asset.origin == origin))


def emit_alert(
    db: Session,
    *,
    origin: str,
    module: str,
    event_type: str,
    severity: str,
    title: str,
    description: str = "",
    asset_id: int | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    indicator: str | None = None,
    data: dict | None = None,
    ts: datetime | None = None,
    correlate: bool = True,
) -> tuple[SecurityAlert, bool]:
    """Store (or deduplicate) an alert. Returns (alert, is_new)."""
    if severity not in SEVERITY_WEIGHT:
        raise ValueError(f"invalid severity {severity}")
    ts = _aware(ts or datetime.now(timezone.utc))
    if asset_id is None:
        asset = asset_for_ip(db, src_ip, origin) or asset_for_ip(db, dst_ip, origin)
        asset_id = asset.id if asset else None
    entity = str(asset_id) if asset_id else src_ip
    fp = fingerprint(origin, module, event_type, entity, indicator)

    existing = db.scalar(
        select(SecurityAlert).where(SecurityAlert.fingerprint == fp, SecurityAlert.origin == origin)
        .order_by(SecurityAlert.last_seen.desc()).limit(1)
    )
    if existing and ts - _aware(existing.last_seen) <= DEDUP_WINDOW:
        existing.count += 1
        existing.last_seen = ts
        if SEVERITY_WEIGHT[severity] > SEVERITY_WEIGHT[existing.severity]:
            existing.severity = severity
        db.commit()
        manager.publish("alerts", "updated", alert_to_dict(existing), origin)
        return existing, False

    alert = SecurityAlert(
        origin=origin, ts=ts, last_seen=ts, module=module, event_type=event_type, severity=severity, title=title,
        description=description, asset_id=asset_id, src_ip=src_ip, dst_ip=dst_ip, indicator=indicator,
        fingerprint=fp, data=data or {},
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    if correlate:
        from app.services.threat_correlation.engine import correlate_alert

        correlate_alert(db, alert)
    manager.publish("alerts", "created", alert_to_dict(alert), origin)
    return alert, True
