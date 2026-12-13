"""PDF tool 12 — File Integrity Monitor (SHA-256 baselines).

Only hashes and metadata are stored; file contents are never read into the
database or returned by the API. Monitored paths must sit under one of the
FIM_ALLOWED_ROOTS so the API cannot be used to fingerprint arbitrary files.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import FileIntegrityRecord, FIMEvent, FIMPath
from app.services.events import emit_alert
from app.websocket.manager import manager

MAX_FILES = 5000
CHUNK = 1 << 20


class FIMScopeError(PermissionError):
    pass


def validate_path(path: str) -> Path:
    p = Path(path).expanduser().resolve()
    roots = get_settings().fim_roots
    if not any(p == r or r in p.parents for r in roots):
        raise FIMScopeError(f"{p} is outside FIM_ALLOWED_ROOTS ({', '.join(map(str, roots))}).")
    if not p.exists():
        raise FileNotFoundError(f"{p} does not exist.")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(root: Path, recursive: bool) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    it = root.rglob("*") if recursive else root.glob("*")
    for f in it:
        if f.is_file() and not f.is_symlink():
            files.append(f)
            if len(files) >= MAX_FILES:
                break
    return sorted(files)


def snapshot(root: Path, recursive: bool) -> dict[str, dict]:
    out = {}
    for f in walk(root, recursive):
        try:
            st = f.stat()
            out[str(f)] = {"sha256": sha256_file(f), "size": st.st_size, "mtime": st.st_mtime}
        except (PermissionError, OSError):
            out[str(f)] = {"sha256": None, "size": 0, "mtime": 0}
    return out


def create_baseline(db: Session, mp: FIMPath) -> int:
    root = validate_path(mp.path)
    snap = snapshot(root, mp.recursive)
    db.execute(delete(FileIntegrityRecord).where(FileIntegrityRecord.path_id == mp.id))
    db.flush()
    now = datetime.now(timezone.utc)
    for fp, meta in snap.items():
        db.add(FileIntegrityRecord(path_id=mp.id, file_path=fp, status="ok", baseline_at=now, last_checked=now, **meta))
    mp.baseline_at = mp.last_check = now
    db.commit()
    db.expire(mp, ["records"])
    return len(snap)


def check(db: Session, mp: FIMPath) -> dict:
    root = validate_path(mp.path)
    now = datetime.now(timezone.utc)
    current = snapshot(root, mp.recursive)
    records = {r.file_path: r for r in db.scalars(select(FileIntegrityRecord).where(FileIntegrityRecord.path_id == mp.id))}
    changes = {"modified": [], "deleted": [], "created": []}
    for fp, rec in records.items():
        cur = current.get(fp)
        if cur is None:
            if rec.status != "deleted":
                changes["deleted"].append(fp)
                db.add(FIMEvent(origin=mp.origin, path_id=mp.id, file_path=fp, change="deleted", old_hash=rec.sha256))
                rec.status = "deleted"
        elif cur["sha256"] != rec.sha256:
            if rec.status != "modified" or rec.last_checked is None:
                changes["modified"].append(fp)
                db.add(FIMEvent(origin=mp.origin, path_id=mp.id, file_path=fp, change="modified",
                                old_hash=rec.sha256, new_hash=cur["sha256"]))
            rec.status = "modified"
        rec.last_checked = now
    for fp, cur in current.items():
        if fp not in records:
            changes["created"].append(fp)
            db.add(FIMEvent(origin=mp.origin, path_id=mp.id, file_path=fp, change="created", new_hash=cur["sha256"]))
            db.add(FileIntegrityRecord(path_id=mp.id, file_path=fp, status="new", last_checked=now, **cur))
    mp.last_check = now
    db.commit()
    db.expire(mp, ["records"])
    for kind, files in changes.items():
        if not files:
            continue
        sev = {"modified": "high", "deleted": "high", "created": "medium"}[kind]
        emit_alert(db, origin=mp.origin, module="fim", event_type=f"fim_{kind}", severity=sev,
                   title=f"{len(files)} file(s) {kind} under {Path(mp.path).name}/",
                   description="; ".join(os.path.relpath(f, mp.path) if f != mp.path else f for f in files[:10]),
                   indicator=mp.path, data={"files": files[:50]})
    summary = {k: len(v) for k, v in changes.items()} | {"files_checked": len(current), "path": mp.path}
    manager.publish("fim", "checked", summary, mp.origin)
    return {**summary, "changes": changes}


def accept_changes(db: Session, mp: FIMPath) -> int:
    """Re-baseline after an authorized change."""
    return create_baseline(db, mp)


def check_all(db: Session) -> list[dict]:
    out = []
    for mp in db.scalars(select(FIMPath).where(FIMPath.is_active.is_(True), FIMPath.origin == "live")):
        try:
            out.append(check(db, mp))
        except (FileNotFoundError, FIMScopeError) as exc:
            out.append({"path": mp.path, "error": str(exc)})
    return out
