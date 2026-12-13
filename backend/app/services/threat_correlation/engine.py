"""Threat correlation engine.

Groups alerts from different modules into incidents and records *why* each
alert was attached. Rules (evaluated in order):

1. Same entity  — alert concerns an asset / source IP already part of an open
   incident whose last event is within CORRELATION_WINDOW.
2. Related entity — the alert's src/dst IP matches an asset or indicator of an
   open incident within the window (e.g. victim and attacker seen together).
3. New incident  — the alert is high/critical on its own, OR the same entity
   accumulated ≥ 2 alerts from ≥ 2 distinct modules within the window
   (multi-signal). Isolated low/info alerts stay uncorrelated (no alert fatigue).

Deduplication happens upstream in the event bus (fingerprints), so a burst of
identical events never creates duplicate incident entries.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import Asset, Incident, IncidentEvent, SecurityAlert
from app.models.security import SEVERITY_WEIGHT
from app.websocket.manager import manager

CORRELATION_WINDOW = timedelta(minutes=30)
# New activity on an asset that already has an OPEN incident joins it for up to 24 h (SOC practice):
# otherwise a recurring scan from the same device opens a new incident every half hour.
SAME_ENTITY_WINDOW = timedelta(hours=24)
OPEN_STATUSES = ("open", "investigating", "contained")

KILL_CHAIN = {
    "new_device": "Reconnaissance / unauthorized access",
    "unauthorized_device": "Reconnaissance / unauthorized access",
    "port_scan_detected": "Reconnaissance",
    "honeypot_interaction": "Reconnaissance / intrusion attempt",
    "dns_suspicious": "Command & control",
    "dns_tunneling": "Exfiltration",
    "arp_spoofing": "Man-in-the-middle",
    "syn_flood": "Impact (denial of service)",
    "ai_anomaly": "Anomalous behaviour",
    "fim_modified": "Persistence / tampering",
    "fim_deleted": "Impact / tampering",
    "fim_created": "Persistence",
    "syslog_auth_failure": "Credential access",
    "syslog_critical": "System event",
    "ioc_match": "Known threat indicator",
    "tls_expiring": "Hygiene",
    "weak_headers": "Hygiene",
}

ACTIONS = {
    "new_device": "Identify the owner of the new device and confirm it is authorized; isolate it if unknown.",
    "unauthorized_device": "Quarantine the unauthorized device on a restricted VLAN until verified.",
    "port_scan_detected": "Review firewall rules for the scanned host and block the scanning source.",
    "honeypot_interaction": "Block the source IP at the perimeter and search logs for the same source.",
    "dns_suspicious": "Sinkhole or block the suspicious domain and inspect the requesting host.",
    "dns_tunneling": "Inspect DNS payload volume from the host; block the tunnel domain; capture traffic.",
    "arp_spoofing": "Enable Dynamic ARP Inspection / static ARP for the gateway; locate the spoofing MAC on the switch.",
    "syn_flood": "Enable SYN cookies, rate-limit new connections and contact upstream for filtering.",
    "ai_anomaly": "Compare the host's current traffic with its baseline and review the top deviating features.",
    "fim_modified": "Verify the change against change-management records; restore from a known-good copy if unauthorized.",
    "fim_deleted": "Restore the deleted file from backup and review who had write access.",
    "fim_created": "Inspect the new file's origin and hash it against threat intelligence.",
    "syslog_auth_failure": "Check for brute-force patterns; enforce lockout and MFA on the targeted account.",
    "ioc_match": "Block the indicator and hunt for other hosts contacting it.",
}


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _entity_key(alert: SecurityAlert) -> str:
    return f"asset:{alert.asset_id}" if alert.asset_id else f"ip:{alert.src_ip or alert.indicator or 'unknown'}"


def _open_incidents(db: Session, origin: str, since: datetime) -> list[Incident]:
    return list(db.scalars(select(Incident).where(
        Incident.origin == origin, Incident.status.in_(OPEN_STATUSES), Incident.last_event_at >= since)))


def _incident_ips(inc: Incident) -> set[str]:
    ips = {a.ip for a in inc.assets}
    for ev in inc.events:
        for ip in (ev.alert.src_ip, ev.alert.dst_ip, ev.alert.indicator):
            if ip:
                ips.add(ip)
    return ips


def _find_match(db: Session, alert: SecurityAlert) -> tuple[Incident | None, str]:
    ts = _aware(alert.ts)
    key = _entity_key(alert)
    for inc in sorted(_open_incidents(db, alert.origin, ts - SAME_ENTITY_WINDOW), key=lambda i: _aware(i.last_event_at), reverse=True):
        if inc.correlation_key == key:  # same primary entity, incident still open
            n = len(inc.events)
            gap = int((ts - _aware(inc.last_event_at)).total_seconds() // 60)
            return inc, (f"Same entity ({key.replace(':', ' ')}) as {n} event(s) in open incident {inc.ref} "
                         f"(last activity {max(gap, 0)} min earlier).")
    candidates = _open_incidents(db, alert.origin, ts - CORRELATION_WINDOW)
    for inc in candidates:
        asset_ids = {a.id for a in inc.assets}
        if alert.asset_id and alert.asset_id in asset_ids:
            n = len(inc.events)
            return inc, (f"Same entity ({key.replace(':', ' ')}) as {n} event(s) already in {inc.ref}, "
                         f"within the {int(CORRELATION_WINDOW.total_seconds() // 60)}-minute correlation window.")
    alert_ips = {ip for ip in (alert.src_ip, alert.dst_ip, alert.indicator) if ip}
    for inc in candidates:
        shared = alert_ips & _incident_ips(inc)
        if shared:
            return inc, (f"Related entity: {', '.join(sorted(shared))} already appears in {inc.ref} "
                         f"(attacker/victim relationship) within the correlation window.")
    return None, ""


def _recent_uncorrelated(db: Session, alert: SecurityAlert) -> list[SecurityAlert]:
    ts = _aware(alert.ts)
    cond = [SecurityAlert.asset_id == alert.asset_id] if alert.asset_id else [SecurityAlert.src_ip == alert.src_ip]
    return list(db.scalars(select(SecurityAlert).where(
        SecurityAlert.origin == alert.origin, SecurityAlert.incident_id.is_(None), SecurityAlert.id != alert.id,
        SecurityAlert.ts >= ts - CORRELATION_WINDOW, SecurityAlert.ts <= ts + timedelta(seconds=1), or_(*cond),
    ).order_by(SecurityAlert.ts)))


def _severity_from_weight(w: int) -> str:
    return {v: k for k, v in SEVERITY_WEIGHT.items()}[max(0, min(4, w))]


def recompute_incident(inc: Incident) -> None:
    alerts = [e.alert for e in inc.events]
    if not alerts:
        return
    max_w = max(SEVERITY_WEIGHT[a.severity] for a in alerts)
    modules = {a.module for a in alerts}
    if len(modules) >= 3:
        max_w = min(4, max_w + 1)  # multi-stage activity escalates severity
    inc.severity = _severity_from_weight(max_w)
    crit_bonus = 10 if any(a.device_type in ("server", "firewall", "router") for a in inc.assets) else 0
    inc.risk_score = float(min(100, 15 * max_w + 8 * len(modules) + 3 * min(len(alerts), 10) + crit_bonus))
    inc.first_event_at = min(_aware(a.ts) for a in alerts)
    inc.last_event_at = max(_aware(a.last_seen) for a in alerts)
    actions: list[str] = []
    for a in sorted(alerts, key=lambda x: -SEVERITY_WEIGHT[x.severity]):
        act = ACTIONS.get(a.event_type)
        if act and act not in actions:
            actions.append(act)
    inc.recommended_actions = actions[:6]
    stages = []
    for a in sorted(alerts, key=lambda x: _aware(x.ts)):
        st = KILL_CHAIN.get(a.event_type, a.event_type)
        if st not in stages:
            stages.append(st)
    primary = None
    if inc.correlation_key.startswith("asset:"):
        pid = int(inc.correlation_key.split(":")[1])
        primary = next((a for a in inc.assets if a.id == pid), None)
    if primary is None and inc.assets:
        counts: dict[int, int] = {}
        for a in alerts:
            if a.asset_id:
                counts[a.asset_id] = counts.get(a.asset_id, 0) + 1
        best = max(counts, key=counts.get) if counts else None
        primary = next((a for a in inc.assets if a.id == best), inc.assets[0])
    if primary is not None:
        target = primary.label or primary.hostname or primary.ip
    else:
        target = alerts[0].src_ip or alerts[0].indicator or "unknown source"
    if len(modules) >= 2:
        inc.title = f"Multi-stage activity on {target}"
    elif len(alerts) > 1:
        inc.title = f"{alerts[0].title} (+{len(alerts) - 1} related)"
    else:
        inc.title = alerts[0].title
    inc.summary = (f"{len(alerts)} correlated event(s) from {len(modules)} module(s) "
                   f"({', '.join(sorted(modules))}). Observed stages: {' → '.join(stages)}.")
    inc.updated_at = datetime.now(timezone.utc)


def _attach(db: Session, inc: Incident, alert: SecurityAlert, reason: str) -> None:
    alert.incident_id = inc.id
    db.add(IncidentEvent(incident_id=inc.id, alert_id=alert.id, reason=reason, added_at=_aware(alert.ts)))
    if alert.asset_id:
        asset = db.get(Asset, alert.asset_id)
        if asset and asset not in inc.assets:
            inc.assets.append(asset)
    db.flush()
    db.refresh(inc)


def incident_summary(inc: Incident) -> dict:
    return {"id": inc.id, "ref": inc.ref, "title": inc.title, "severity": inc.severity, "risk_score": inc.risk_score,
            "status": inc.status, "origin": inc.origin, "event_count": len(inc.events),
            "last_event_at": inc.last_event_at, "asset_ids": [a.id for a in inc.assets]}


def correlate_alert(db: Session, alert: SecurityAlert) -> Incident | None:
    inc, reason = _find_match(db, alert)
    if inc:
        _attach(db, inc, alert, reason)
        recompute_incident(inc)
        db.commit()
        manager.publish("incidents", "updated", incident_summary(inc), alert.origin)
        return inc

    priors = _recent_uncorrelated(db, alert)
    modules = {a.module for a in priors} | {alert.module}
    strong = SEVERITY_WEIGHT[alert.severity] >= SEVERITY_WEIGHT["high"]
    multi_signal = len(priors) >= 1 and len(modules) >= 2
    if not (strong or multi_signal):
        return None

    inc = Incident(origin=alert.origin, ref="pending", title=alert.title, severity=alert.severity,
                   correlation_key=_entity_key(alert), created_at=_aware(alert.ts))
    db.add(inc)
    db.flush()
    inc.ref = f"INC-{_aware(alert.ts).year}-{inc.id:04d}"
    for p in priors:
        _attach(db, inc, p, f"Preceding event on the same entity within the correlation window "
                            f"({p.module}: {p.event_type}).")
    trigger = ("High-severity event opened this incident." if strong and not multi_signal else
               f"Multi-signal rule: {len(priors) + 1} events from {len(modules)} modules on the same entity "
               f"within {int(CORRELATION_WINDOW.total_seconds() // 60)} minutes.")
    _attach(db, inc, alert, trigger)
    recompute_incident(inc)
    db.commit()
    manager.publish("incidents", "created", incident_summary(inc), alert.origin)
    return inc
