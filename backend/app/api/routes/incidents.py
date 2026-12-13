from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import or_, select

from app.api.deps import DB, Mode, Operator, Reader, audit
from app.models import Incident, IncidentNote, SecurityAlert
from app.schemas import IncidentUpdate, NoteIn
from app.services.events import alert_to_dict
from app.services.threat_correlation.engine import KILL_CHAIN, incident_summary
from app.websocket.manager import manager

router = APIRouter(tags=["incidents"])


def incident_to_dict(i: Incident, full: bool = False) -> dict:
    d = {**incident_summary(i), "summary": i.summary, "assignee": i.assignee, "created_at": i.created_at,
         "updated_at": i.updated_at, "first_event_at": i.first_event_at, "resolved_at": i.resolved_at,
         "modules": sorted({e.alert.module for e in i.events}),
         "assets": [{"id": a.id, "ip": a.ip, "label": a.label or a.hostname, "device_type": a.device_type, "status": a.status}
                    for a in i.assets]}
    if full:
        d["recommended_actions"] = i.recommended_actions
        d["timeline"] = [{"id": e.id, "added_at": e.added_at, "reason": e.reason,
                          "stage": KILL_CHAIN.get(e.alert.event_type, e.alert.event_type), "alert": alert_to_dict(e.alert)}
                         for e in sorted(i.events, key=lambda e: e.alert.ts)]
        d["notes"] = [{"id": n.id, "created_at": n.created_at, "author": n.author, "kind": n.kind, "body": n.body,
                       "evidence_ref": n.evidence_ref} for n in i.notes]
    return d


@router.get("/incidents")
def list_incidents(db: DB, mode: Mode, _: Reader, severity: str | None = None, status: str | None = None,
                   asset_id: int | None = None, date_from: datetime | None = None, date_to: datetime | None = None,
                   q: str | None = None):
    stmt = select(Incident).where(Incident.origin == mode)
    if severity:
        stmt = stmt.where(Incident.severity.in_(severity.split(",")))
    if status:
        stmt = stmt.where(Incident.status.in_(status.split(",")))
    if date_from:
        stmt = stmt.where(Incident.last_event_at >= date_from)
    if date_to:
        stmt = stmt.where(Incident.first_event_at <= date_to)
    if q:
        stmt = stmt.where(or_(Incident.ref.ilike(f"%{q}%"), Incident.title.ilike(f"%{q}%")))
    rows = db.scalars(stmt.order_by(Incident.last_event_at.desc())).all()
    if asset_id:
        rows = [i for i in rows if any(a.id == asset_id for a in i.assets)]
    return [incident_to_dict(i) for i in rows]


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, db: DB, mode: Mode, _: Reader):
    i = db.get(Incident, incident_id)
    if not i or i.origin != mode:
        raise HTTPException(404, "Incident not found in the current mode.")
    return incident_to_dict(i, full=True)


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: int, body: IncidentUpdate, db: DB, mode: Mode, user: Operator, request: Request):
    i = db.get(Incident, incident_id)
    if not i or i.origin != mode:
        raise HTTPException(404, "Incident not found in the current mode.")
    if body.status and body.status != i.status:
        db.add(IncidentNote(incident_id=i.id, author=user.email, kind="status",
                            body=f"Status changed from {i.status} to {body.status}."))
        i.status = body.status
        i.resolved_at = datetime.now(timezone.utc) if body.status in ("resolved", "false_positive") else None
    if body.assignee is not None and body.assignee != i.assignee:
        db.add(IncidentNote(incident_id=i.id, author=user.email, kind="status", body=f"Assigned to {body.assignee or 'nobody'}."))
        i.assignee = body.assignee or None
    i.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(i)
    audit(db, user, "incident.update", i.ref, body.model_dump(exclude_none=True), request)
    manager.publish("incidents", "updated", incident_summary(i), i.origin)
    return incident_to_dict(i, full=True)


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: int, body: NoteIn, db: DB, mode: Mode, user: Operator, request: Request):
    i = db.get(Incident, incident_id)
    if not i or i.origin != mode:
        raise HTTPException(404, "Incident not found in the current mode.")
    n = IncidentNote(incident_id=i.id, author=user.email, kind=body.kind, body=body.body, evidence_ref=body.evidence_ref)
    db.add(n)
    i.updated_at = datetime.now(timezone.utc)
    db.commit()
    audit(db, user, "incident.note", i.ref, {"kind": body.kind}, request)
    return {"id": n.id, "created_at": n.created_at, "author": n.author, "kind": n.kind, "body": n.body,
            "evidence_ref": n.evidence_ref}


@router.get("/alerts")
def list_alerts(db: DB, mode: Mode, _: Reader, severity: str | None = None, module: str | None = None,
                uncorrelated: bool = False, limit: int = 200):
    stmt = select(SecurityAlert).where(SecurityAlert.origin == mode)
    if severity:
        stmt = stmt.where(SecurityAlert.severity.in_(severity.split(",")))
    if module:
        stmt = stmt.where(SecurityAlert.module == module)
    if uncorrelated:
        stmt = stmt.where(SecurityAlert.incident_id.is_(None))
    return [alert_to_dict(a) for a in db.scalars(stmt.order_by(SecurityAlert.last_seen.desc()).limit(min(limit, 1000)))]


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, db: DB, mode: Mode, user: Operator):
    a = db.get(SecurityAlert, alert_id)
    if not a or a.origin != mode:
        raise HTTPException(404, "Alert not found in the current mode.")
    a.acknowledged = True
    db.commit()
    return alert_to_dict(a)
