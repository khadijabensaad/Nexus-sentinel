"""Runs audits as background jobs and persists structured results."""
from __future__ import annotations

from datetime import datetime, timezone

from app.database.session import SessionLocal
from app.models import SecurityAudit
from app.services.events import emit_alert
from app.services.security_audit import dir_enum, firewall, headers, password_policy, tls
from app.websocket.manager import manager


def audit_to_dict(a: SecurityAudit, full: bool = True) -> dict:
    d = {"id": a.id, "kind": a.kind, "target": a.target, "status": a.status, "started_at": a.started_at,
         "finished_at": a.finished_at, "score": a.score, "grade": a.grade, "summary": a.summary,
         "origin": a.origin, "error": a.error, "requested_by": a.requested_by,
         "finding_count": len(a.findings or []),
         "severity_counts": _counts(a.findings or [])}
    if full:
        d["findings"], d["details"] = a.findings, a.details
    return d


def _counts(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out


def _execute(kind: str, target: str, params: dict) -> dict:
    if kind == "headers":
        return headers.audit_headers(target)
    if kind == "tls":
        return tls.audit_tls(target, int(params.get("port", 443)))
    if kind == "dir_enum":
        return dir_enum.enumerate_paths(target, params.get("words"))
    if kind == "password_policy":
        return password_policy.simulate(params.get("accounts", []), params.get("sshd_config"),
                                        params.get("lockout_threshold", 5), float(params.get("rate", 10)))
    if kind == "firewall":
        return firewall.assess(target, [int(p) for p in params.get("ports", [22, 23, 80, 443, 445, 3389, 8080])],
                               params.get("mode", "auto"))
    raise ValueError(f"unknown audit kind {kind}")


def run_audit_job(audit_id: int, params: dict) -> None:
    db = SessionLocal()
    audit = db.get(SecurityAudit, audit_id)
    try:
        manager.publish("audits", "started", {"id": audit_id, "kind": audit.kind}, audit.origin)
        result = _execute(audit.kind, audit.target, params)
        audit.score, audit.grade = result["score"], result["grade"]
        audit.findings, audit.details = result["findings"], result["details"]
        c = _counts(result["findings"])
        audit.summary = (f"Score {result['score']:.0f}/100 (grade {result['grade']}). "
                         + (", ".join(f"{v} {k}" for k, v in sorted(c.items())) or "No findings") + ".")
        audit.status = "completed"
        audit.finished_at = datetime.now(timezone.utc)
        db.commit()
        cert = (result["details"].get("certificate") or {}) if audit.kind == "tls" else {}
        if cert and cert.get("days_left", 999) <= 30:
            emit_alert(db, origin=audit.origin, module="audit", event_type="tls_expiring",
                       severity="high" if cert["days_left"] <= 14 else "medium",
                       title=f"TLS certificate expiring: {audit.target}",
                       description=f"{cert['days_left']} days left (until {cert['not_after']}).", indicator=audit.target)
        if audit.kind == "headers" and result["score"] < 45:
            emit_alert(db, origin=audit.origin, module="audit", event_type="weak_headers", severity="low",
                       title=f"Weak HTTP security headers: {audit.target}", description=audit.summary,
                       indicator=audit.target)
        manager.publish("audits", "completed", audit_to_dict(audit, full=False), audit.origin)
    except Exception as exc:
        db.rollback()
        audit = db.get(SecurityAudit, audit_id)
        audit.status, audit.error = "failed", f"{type(exc).__name__}: {exc}"
        audit.finished_at = datetime.now(timezone.utc)
        db.commit()
        manager.publish("audits", "failed", {"id": audit_id, "error": audit.error}, audit.origin)
    finally:
        db.close()
