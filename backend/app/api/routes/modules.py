"""File integrity, honeypot, IoC, reports, assistant, sensor channel and analyst channel routes."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy import select

from app.api.deps import DB, Admin, LiveOnly, Mode, Operator, Reader, audit
from app.core.config import get_settings
from app.models import ChannelMessage, FileIntegrityRecord, FIMEvent, FIMPath, HoneypotSession, IoC, Report, SensorSession
from app.schemas import AskIn, ChannelMessageIn, FIMPathIn, HandshakeIn, IoCIn, ReportIn, SensorMessageIn
from app.services.assistant.service import ask
from app.services.file_integrity.service import FIMScopeError, check, create_baseline, validate_path
from app.services.honeypot.service import honeypot
from app.services.ioc_extractor.service import extract, ingest_text, ioc_to_dict
from app.services.reporting.service import CSV_KINDS, build_csv, report_to_dict, save_report
from app.services.secure_channel import service as channel
from app.services.traffic_monitor.pipeline import pipelines
from app.websocket.manager import manager

router = APIRouter()


# --------------------------------------------------------------------- FIM
def fim_path_to_dict(p: FIMPath) -> dict:
    counts = Counter(r.status for r in p.records)
    return {"id": p.id, "path": p.path, "recursive": p.recursive, "is_active": p.is_active, "created_at": p.created_at,
            "baseline_at": p.baseline_at, "last_check": p.last_check, "files": len(p.records), "status_counts": dict(counts),
            "origin": p.origin}


@router.get("/fim/roots", tags=["fim"])
def fim_roots(_: Reader):
    return {"allowed_roots": [str(r) for r in get_settings().fim_roots], "interval_s": get_settings().fim_interval_s}


@router.get("/fim/paths", tags=["fim"])
def fim_paths(db: DB, mode: Mode, _: Reader):
    return [fim_path_to_dict(p) for p in db.scalars(select(FIMPath).where(FIMPath.origin == mode).order_by(FIMPath.id))]


@router.post("/fim/paths", status_code=201, tags=["fim"])
def fim_add(body: FIMPathIn, db: DB, _live: LiveOnly, user: Admin, request: Request):
    try:
        p = validate_path(body.path)
    except FIMScopeError as exc:
        raise HTTPException(403, str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    mp = FIMPath(origin="live", path=str(p), recursive=body.recursive)
    db.add(mp)
    db.commit()
    n = create_baseline(db, mp)
    audit(db, user, "fim.add", str(p), {"files": n}, request)
    db.refresh(mp)
    return fim_path_to_dict(mp)


@router.delete("/fim/paths/{path_id}", tags=["fim"])
def fim_delete(path_id: int, db: DB, _live: LiveOnly, user: Admin, request: Request):
    mp = db.get(FIMPath, path_id)
    if not mp or mp.origin != "live":
        raise HTTPException(404, "Monitored path not found.")
    db.delete(mp)
    db.commit()
    audit(db, user, "fim.remove", mp.path, request=request)
    return {"deleted": path_id}


@router.post("/fim/paths/{path_id}/baseline", tags=["fim"])
def fim_baseline(path_id: int, db: DB, mode: Mode, user: Operator, request: Request):
    mp = db.get(FIMPath, path_id)
    if not mp or mp.origin != mode:
        raise HTTPException(404, "Monitored path not found in the current mode.")
    n = create_baseline(db, mp)
    audit(db, user, "fim.baseline", mp.path, {"files": n}, request)
    return {"files": n, "baseline_at": mp.baseline_at}


@router.post("/fim/paths/{path_id}/check", tags=["fim"])
def fim_check(path_id: int, db: DB, mode: Mode, user: Operator):
    mp = db.get(FIMPath, path_id)
    if not mp or mp.origin != mode:
        raise HTTPException(404, "Monitored path not found in the current mode.")
    try:
        return check(db, mp)
    except (FIMScopeError, FileNotFoundError) as exc:
        raise HTTPException(409, str(exc))


@router.get("/fim/paths/{path_id}/records", tags=["fim"])
def fim_records(path_id: int, db: DB, mode: Mode, _: Reader):
    mp = db.get(FIMPath, path_id)
    if not mp or mp.origin != mode:
        raise HTTPException(404, "Monitored path not found in the current mode.")
    rows = db.scalars(select(FileIntegrityRecord).where(FileIntegrityRecord.path_id == path_id).order_by(FileIntegrityRecord.file_path))
    return [{"id": r.id, "file_path": r.file_path, "relative": str(Path(r.file_path).relative_to(mp.path)) if r.file_path.startswith(mp.path) else r.file_path,
             "sha256": r.sha256, "size": r.size, "status": r.status, "baseline_at": r.baseline_at, "last_checked": r.last_checked}
            for r in rows]


@router.get("/fim/events", tags=["fim"])
def fim_events(db: DB, mode: Mode, _: Reader, limit: int = 200):
    return [{"id": e.id, "ts": e.ts, "path_id": e.path_id, "file_path": e.file_path, "change": e.change,
             "old_hash": e.old_hash, "new_hash": e.new_hash}
            for e in db.scalars(select(FIMEvent).where(FIMEvent.origin == mode).order_by(FIMEvent.ts.desc()).limit(limit))]


# ---------------------------------------------------------------- honeypot
@router.get("/honeypot/status", tags=["honeypot"])
def hp_status(_: Reader):
    return honeypot.status()


@router.post("/honeypot/start", tags=["honeypot"])
async def hp_start(db: DB, _live: LiveOnly, user: Admin, request: Request):
    st = await honeypot.start()
    audit(db, user, "honeypot.start", st["host"], request=request)
    return st


@router.post("/honeypot/stop", tags=["honeypot"])
async def hp_stop(db: DB, user: Admin, request: Request):
    st = await honeypot.stop()
    audit(db, user, "honeypot.stop", request=request)
    return st


@router.get("/honeypot/sessions", tags=["honeypot"])
def hp_sessions(db: DB, mode: Mode, _: Reader, limit: int = 100):
    return [{"id": s.id, "service": s.service, "port": s.port, "src_ip": s.src_ip, "src_port": s.src_port,
             "started_at": s.started_at, "bytes_in": s.bytes_in, "interactions": s.interactions, "alert_id": s.alert_id}
            for s in db.scalars(select(HoneypotSession).where(HoneypotSession.origin == mode)
                                .order_by(HoneypotSession.started_at.desc()).limit(limit))]


@router.get("/honeypot/stats", tags=["honeypot"])
def hp_stats(db: DB, mode: Mode, _: Reader):
    rows = db.scalars(select(HoneypotSession).where(HoneypotSession.origin == mode)).all()
    cmds = Counter(i["data"].split()[0] for s in rows for i in s.interactions
                   if i["dir"] == "in" and i["data"] and not i["data"].startswith(("login:", "password:")))
    return {"sessions": len(rows), "unique_sources": len({s.src_ip for s in rows}),
            "by_service": dict(Counter(s.service for s in rows)), "top_sources": Counter(s.src_ip for s in rows).most_common(5),
            "top_commands": cmds.most_common(8)}


# --------------------------------------------------------------------- IoC
@router.get("/ioc", tags=["ioc"])
def list_iocs(db: DB, mode: Mode, _: Reader, type: str | None = None, verified: bool | None = None, q: str | None = None):
    stmt = select(IoC).where(IoC.origin == mode)
    if type:
        stmt = stmt.where(IoC.ioc_type == type)
    if verified is not None:
        stmt = stmt.where(IoC.verified.is_(verified))
    if q:
        stmt = stmt.where(IoC.value.ilike(f"%{q}%"))
    return [ioc_to_dict(i) for i in db.scalars(stmt.order_by(IoC.verified.desc(), IoC.last_seen.desc()).limit(500))]


@router.get("/ioc/providers", tags=["ioc"])
def ioc_providers(_: Reader):
    s = get_settings()
    return [{"name": "local-blocklist", "configured": Path(s.local_blocklist_path).exists()},
            {"name": "abuseipdb", "configured": bool(s.abuseipdb_api_key)},
            {"name": "virustotal", "configured": bool(s.virustotal_api_key)}]


@router.post("/ioc/extract", tags=["ioc"])
def ioc_extract(body: IoCIn, db: DB, mode: Mode, user: Operator, request: Request):
    if not body.store:
        return {"stored": False, "indicators": extract(body.text)}
    if mode != "live":
        raise HTTPException(409, "Storing indicators only runs in Live Mode. Use preview (store=false) in Demo Mode.")
    rows = ingest_text(db, body.text, body.source, "live", lookup=body.lookup)
    audit(db, user, "ioc.extract", body.source, {"count": len(rows)}, request)
    return {"stored": True, "indicators": [ioc_to_dict(r) for r in rows]}


# ----------------------------------------------------------------- reports
@router.get("/reports", tags=["reports"])
def list_reports(db: DB, mode: Mode, _: Reader):
    return [report_to_dict(r) for r in db.scalars(select(Report).where(Report.origin == mode).order_by(Report.created_at.desc()))]


@router.post("/reports", status_code=201, tags=["reports"])
def create_report(body: ReportIn, db: DB, mode: Mode, user: Operator, request: Request):
    if body.format == "csv" and body.kind not in CSV_KINDS:
        raise HTTPException(422, f"CSV is available for: {', '.join(CSV_KINDS)}.")
    if body.format == "pdf" and body.kind in ("alerts", "incidents", "iocs"):
        raise HTTPException(422, "Use CSV for raw exports; PDF kinds: executive, assets, audits, threats, incident, risk.")
    r = save_report(db, body.kind, body.format, mode, user.email, body.incident_id)
    audit(db, user, "report.create", r.title, {"format": body.format}, request)
    return report_to_dict(r)


@router.get("/reports/{report_id}/download", tags=["reports"])
def download_report(report_id: int, db: DB, mode: Mode, _: Reader):
    r = db.get(Report, report_id)
    if not r or r.origin != mode or not Path(r.path).exists():
        raise HTTPException(404, "Report file not found.")
    media = "application/pdf" if r.format == "pdf" else "text/csv"
    return FileResponse(r.path, media_type=media, filename=Path(r.path).name)


@router.get("/exports/{kind}.csv", tags=["reports"])
def export_csv(kind: str, db: DB, mode: Mode, _: Reader):
    if kind not in CSV_KINDS:
        raise HTTPException(404, "Unknown export.")
    return Response(build_csv(db, kind, mode), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="nexus-{kind}-{mode}.csv"'})


# --------------------------------------------------------------- assistant
@router.post("/assistant/ask", tags=["assistant"])
def assistant(body: AskIn, db: DB, mode: Mode, _: Reader):
    return ask(db, body.question, mode)


# ------------------------------------------------- sensor secure channel
@router.get("/sensor/identity", tags=["secure-channel"])
def sensor_identity(db: DB, _: Reader):
    return channel.server_identity(db)


@router.post("/sensor/handshake", tags=["secure-channel"])
def sensor_handshake(body: HandshakeIn, db: DB):
    try:
        return channel.handshake(db, body.sensor_name, body.sensor_pub, body.token)
    except channel.ChannelError as exc:
        raise HTTPException(401, str(exc))


@router.post("/sensor/ingest", tags=["secure-channel"])
def sensor_ingest(body: SensorMessageIn, db: DB):
    try:
        payload = channel.open_message(db, body.session_id, body.counter, body.nonce, body.ciphertext)
    except channel.ChannelError as exc:
        raise HTTPException(401, str(exc))
    packets = payload.get("packets", [])[:20000]
    pipelines["live"].ingest(packets)
    if payload.get("meta"):
        sess = db.scalar(select(SensorSession).where(SensorSession.session_id == body.session_id))
        sess.meta = payload["meta"]
        db.commit()
    return {"accepted": len(packets)}


@router.get("/sensor/sessions", tags=["secure-channel"])
def sensor_sessions(db: DB, _: Reader):
    return [channel.session_to_dict(s) for s in db.scalars(select(SensorSession).order_by(SensorSession.last_seen.desc()).limit(50))]


# ------------------------------------------- analyst end-to-end channel
@router.get("/channel/messages", tags=["secure-channel"])
def channel_messages(db: DB, _: Reader, room: str = "soc", hours: int = 72):
    since = datetime.now(timezone.utc) - timedelta(hours=min(hours, 24 * 30))
    rows = db.scalars(select(ChannelMessage).where(ChannelMessage.room == room, ChannelMessage.ts >= since)
                      .order_by(ChannelMessage.ts).limit(500))
    return [{"id": m.id, "ts": m.ts, "sender": m.sender, "room": m.room, "nonce_b64": m.nonce_b64,
             "ciphertext_b64": m.ciphertext_b64, "key_id": m.key_id} for m in rows]


@router.post("/channel/messages", status_code=201, tags=["secure-channel"])
def channel_post(body: ChannelMessageIn, db: DB, user: Operator):
    m = ChannelMessage(sender=user.email, room=body.room, nonce_b64=body.nonce_b64,
                       ciphertext_b64=body.ciphertext_b64, key_id=body.key_id)
    db.add(m)
    db.commit()
    msg = {"id": m.id, "ts": m.ts, "sender": m.sender, "room": m.room, "nonce_b64": m.nonce_b64,
           "ciphertext_b64": m.ciphertext_b64, "key_id": m.key_id}
    manager.publish("channel", "message", msg)
    return msg
