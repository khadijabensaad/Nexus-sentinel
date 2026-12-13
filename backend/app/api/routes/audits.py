from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select

from app.api.deps import DB, LiveOnly, Mode, Operator, Reader, audit
from app.core.scope import RateLimitError, ScopeError, ensure_in_scope, ensure_url_in_scope, scan_limiter
from app.models import SecurityAudit
from app.schemas import AuditIn
from app.services import jobs
from app.services.security_audit.runner import audit_to_dict, run_audit_job

router = APIRouter(prefix="/audits", tags=["audits"])


@router.get("")
def list_audits(db: DB, mode: Mode, _: Reader, kind: str | None = None, limit: int = 100):
    stmt = select(SecurityAudit).where(SecurityAudit.origin == mode)
    if kind:
        stmt = stmt.where(SecurityAudit.kind == kind)
    return [audit_to_dict(a, full=False) for a in db.scalars(stmt.order_by(SecurityAudit.started_at.desc()).limit(limit))]


@router.get("/{audit_id}")
def get_audit(audit_id: int, db: DB, mode: Mode, _: Reader):
    a = db.get(SecurityAudit, audit_id)
    if not a or a.origin != mode:
        raise HTTPException(404, "Audit not found in the current mode.")
    return audit_to_dict(a)


@router.post("", status_code=202)
def start_audit(body: AuditIn, db: DB, _live: LiveOnly, user: Operator, request: Request):
    target = body.target.strip()
    try:
        if body.kind in ("headers", "dir_enum"):
            ensure_url_in_scope(target)
        elif body.kind == "tls":
            host = target.split(":")[0]
            ensure_in_scope(host)
            if ":" in target:
                body.params["port"] = int(target.split(":")[1])
            target = host
        elif body.kind == "firewall":
            ensure_in_scope(target, lab=True)
        if body.kind != "password_policy":
            scan_limiter().hit(user.email)
    except ScopeError as exc:
        audit(db, user, "audit.refused", target, {"kind": body.kind, "reason": str(exc)}, request)
        raise HTTPException(403, str(exc))
    except RateLimitError as exc:
        raise HTTPException(429, str(exc))
    except ValueError:
        raise HTTPException(422, "Port must be a number (host:port).")
    if body.kind == "password_policy" and not body.params.get("accounts") and not body.params.get("sshd_config"):
        raise HTTPException(422, "Provide lab accounts and/or an sshd_config to simulate.")
    # never persist submitted passwords: only non-secret params are stored
    safe_params = {k: v for k, v in body.params.items() if k != "accounts"}
    if body.kind == "password_policy":
        safe_params["accounts"] = [a.get("username", "?") for a in body.params.get("accounts", [])]
        target = target or "lab accounts (offline)"
    a = SecurityAudit(origin="live", kind=body.kind, target=target, status="running", requested_by=user.email,
                      details={"params": safe_params})
    db.add(a)
    db.commit()
    audit(db, user, f"audit.{body.kind}", target, safe_params, request)
    jobs.submit("audit", run_audit_job, a.id, body.params)
    return audit_to_dict(a)
