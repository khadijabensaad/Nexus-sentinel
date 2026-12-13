"""Security reports: PDF (ReportLab) and CSV exports.

Every report states its date, data origin (demo/live), methodology, findings
and recommendations.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import BASE_DIR
from app.models import Asset, Incident, IoC, Report, SecurityAlert, SecurityAudit
from app.services.risk_engine.engine import global_risk

REPORT_DIR = BASE_DIR / "reports_out"
VIOLET = colors.HexColor("#7950E8")
INK = colors.HexColor("#1B1A2E")
MUTED = colors.HexColor("#6B6A80")
SEV_COLORS = {"critical": "#C2183F", "high": "#E5484D", "medium": "#D97706", "low": "#258EC9", "info": "#6B6A80"}

METHODOLOGY = {
    "executive": "Aggregates all NEXUS SENTINEL modules: asset discovery (ping sweep, ARP, TCP/UDP scanning), "
                 "security audits (HTTP headers, TLS, safe directory exposure, offline password simulation, lab "
                 "firewall assessment), passive traffic monitoring (DNS, ARP, SYN, syslog), Isolation Forest anomaly "
                 "detection and rule-based event correlation. Risk scores are computed by the risk engine from open "
                 "alerts, exposed services, incident membership and authorization status.",
    "assets": "Inventory built from ping sweep and ARP discovery inside the authorized scan allowlist, enriched by "
              "TCP connect scans with banner identification.",
    "audits": "Each audit was executed only against allowlisted targets with rate limits. Scores start at 100 and are "
              "reduced per finding according to severity.",
    "threats": "Alerts are normalized by the event bus, deduplicated by fingerprint and correlated into incidents when "
               "they share an entity within a 30-minute window or when one event is high severity.",
    "incident": "Incident timeline reconstructed from the correlated source events with the correlation reason "
                "recorded for each event.",
    "risk": "Global risk = criticality-weighted mean asset risk, increased by the worst open incident.",
}


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=22, textColor=INK, alignment=TA_LEFT, spaceAfter=4),
        "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=10, textColor=MUTED, spaceAfter=14),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=13, textColor=VIOLET, spaceBefore=12, spaceAfter=6),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9.5, leading=13.5, textColor=INK),
        "small": ParagraphStyle("sm", parent=ss["Normal"], fontSize=8, leading=10.5, textColor=MUTED),
    }


def _table(rows: list[list], widths: list[float]) -> Table:
    st = _styles()["small"]
    data = [[Paragraph(str(c), st) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFEBFC")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDD9EE")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def _sev(s: str) -> str:
    return f'<font color="{SEV_COLORS.get(s, "#000")}"><b>{s}</b></font>'


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "NEXUS SENTINEL — confidential security report")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(db: Session, kind: str, origin: str, author: str, incident_id: int | None = None) -> bytes:
    st = _styles()
    now = datetime.now(timezone.utc)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"NEXUS SENTINEL {kind} report")
    el = []
    titles = {"executive": "Executive security report", "assets": "Asset inventory report", "audits": "Security audit report",
              "threats": "Threat summary report", "incident": "Incident timeline report", "risk": "Risk assessment report"}
    el.append(Paragraph(titles.get(kind, "Security report"), st["title"]))
    el.append(Paragraph(f"Generated {now:%Y-%m-%d %H:%M} UTC by {author} · Data origin: <b>{origin.upper()}</b>"
                        + (" (simulated demonstration data)" if origin == "demo" else ""), st["sub"]))
    el.append(Paragraph("Methodology", st["h2"]))
    el.append(Paragraph(METHODOLOGY.get(kind, METHODOLOGY["executive"]), st["body"]))

    assets = db.scalars(select(Asset).where(Asset.origin == origin).order_by(Asset.risk_score.desc())).all()
    incidents = db.scalars(select(Incident).where(Incident.origin == origin).order_by(Incident.risk_score.desc())).all()
    audits = db.scalars(select(SecurityAudit).where(SecurityAudit.origin == origin, SecurityAudit.status == "completed")
                        .order_by(SecurityAudit.started_at.desc())).all()
    recs: list[str] = []

    if kind in ("executive", "risk"):
        gr = global_risk(db, origin)
        el.append(Paragraph("Risk overview", st["h2"]))
        el.append(Paragraph(f"Global risk score: <b>{gr['score']}/100</b>. {gr['explanation']}", st["body"]))
        el.append(_table([["Factor", "Points"]] + [[f["factor"], f["points"]] for f in gr["factors"]], [130 * mm, 30 * mm]))
        el.append(Spacer(1, 6))
        el.append(_table([["Asset", "Type", "Status", "Risk"]] +
                         [[f"{a.label or a.hostname or a.ip} ({a.ip})", a.device_type, a.status, a.risk_score] for a in assets[:12]],
                         [80 * mm, 30 * mm, 25 * mm, 25 * mm]))
    if kind in ("executive", "assets"):
        el.append(Paragraph("Asset inventory", st["h2"]))
        el.append(_table([["IP", "MAC", "Hostname", "Type", "Open ports", "Status"]] +
                         [[a.ip, a.mac or "—", a.hostname or "—", a.device_type,
                           ", ".join(str(p.port) for p in a.ports if p.state.startswith("open")) or "—", a.status] for a in assets],
                         [25 * mm, 30 * mm, 38 * mm, 20 * mm, 35 * mm, 20 * mm]))
        unauth = [a for a in assets if not a.is_authorized]
        if unauth:
            recs.append(f"Verify or quarantine {len(unauth)} device(s) not in the authorized inventory: "
                        + ", ".join(a.ip for a in unauth[:8]) + ".")
    if kind in ("executive", "audits"):
        el.append(Paragraph("Audit results", st["h2"]))
        for au in audits[: (6 if kind == "executive" else 50)]:
            el.append(Paragraph(f"<b>{au.kind}</b> — {au.target} · score {au.score:.0f}/100 (grade {au.grade}) · "
                                f"{au.started_at:%Y-%m-%d %H:%M}", st["body"]))
            if au.findings:
                el.append(_table([["Severity", "Finding", "Remediation"]] +
                                 [[_sev(f["severity"]), f["title"], f.get("remediation", "")] for f in au.findings],
                                 [20 * mm, 65 * mm, 85 * mm]))
            el.append(Spacer(1, 5))
            for f in au.findings:
                if f["severity"] in ("critical", "high") and f.get("remediation"):
                    recs.append(f"[{au.target}] {f['remediation']}")
    if kind in ("executive", "threats"):
        el.append(Paragraph("Incidents", st["h2"]))
        el.append(_table([["Ref", "Title", "Severity", "Risk", "Status", "Events"]] +
                         [[i.ref, i.title, _sev(i.severity), i.risk_score, i.status, len(i.events)] for i in incidents],
                         [26 * mm, 70 * mm, 20 * mm, 14 * mm, 24 * mm, 14 * mm]))
        alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == origin)
                            .order_by(SecurityAlert.ts.desc()).limit(25)).all()
        el.append(Paragraph("Latest alerts", st["h2"]))
        el.append(_table([["Time (UTC)", "Module", "Severity", "Title", "Count"]] +
                         [[f"{a.ts:%m-%d %H:%M}", a.module, _sev(a.severity), a.title, a.count] for a in alerts],
                         [24 * mm, 20 * mm, 20 * mm, 92 * mm, 12 * mm]))
        for i in incidents:
            if i.status in ("open", "investigating"):
                recs.extend(i.recommended_actions[:2])
    if kind == "incident":
        inc = db.get(Incident, incident_id) if incident_id else (incidents[0] if incidents else None)
        if inc:
            el.append(Paragraph(f"{inc.ref} — {inc.title}", st["h2"]))
            el.append(Paragraph(f"Severity {_sev(inc.severity)} · risk {inc.risk_score}/100 · status {inc.status}. {inc.summary}", st["body"]))
            el.append(Spacer(1, 6))
            el.append(_table([["Time (UTC)", "Module", "Event", "Why correlated"]] +
                             [[f"{e.alert.ts:%Y-%m-%d %H:%M:%S}", e.alert.module, e.alert.title, e.reason] for e in inc.events],
                             [30 * mm, 18 * mm, 60 * mm, 62 * mm]))
            if inc.notes:
                el.append(Paragraph("Analyst notes", st["h2"]))
                el.append(_table([["Time", "Author", "Note"]] + [[f"{n.created_at:%m-%d %H:%M}", n.author, n.body] for n in inc.notes],
                                 [28 * mm, 40 * mm, 102 * mm]))
            recs.extend(inc.recommended_actions)
        else:
            el.append(Paragraph("No incident available for this report.", st["body"]))

    el.append(Paragraph("Recommendations", st["h2"]))
    seen = []
    for r in recs:
        if r not in seen:
            seen.append(r)
    if seen:
        for i, r in enumerate(seen[:15], 1):
            el.append(Paragraph(f"{i}. {r}", st["body"]))
    else:
        el.append(Paragraph("No high-priority recommendations at this time.", st["body"]))
    if origin == "demo":
        el.append(Spacer(1, 10))
        el.append(Paragraph("Note: this report was generated from simulated Demo Mode data and does not describe a real network.", st["small"]))
    doc.build(el, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


CSV_KINDS = ("assets", "alerts", "incidents", "audits", "iocs")


def build_csv(db: Session, kind: str, origin: str) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    if kind == "assets":
        w.writerow(["ip", "mac", "hostname", "device_type", "vendor", "status", "risk_score", "authorized", "open_ports", "last_seen", "origin"])
        for a in db.scalars(select(Asset).where(Asset.origin == origin)):
            w.writerow([a.ip, a.mac, a.hostname, a.device_type, a.vendor, a.status, a.risk_score, a.is_authorized,
                        " ".join(str(p.port) for p in a.ports if p.state.startswith("open")), a.last_seen, a.origin])
    elif kind == "alerts":
        w.writerow(["ts", "module", "event_type", "severity", "title", "src_ip", "dst_ip", "indicator", "count", "incident_id", "origin"])
        for a in db.scalars(select(SecurityAlert).where(SecurityAlert.origin == origin).order_by(SecurityAlert.ts.desc())):
            w.writerow([a.ts, a.module, a.event_type, a.severity, a.title, a.src_ip, a.dst_ip, a.indicator, a.count, a.incident_id, a.origin])
    elif kind == "incidents":
        w.writerow(["ref", "title", "severity", "risk_score", "status", "events", "first_event_at", "last_event_at", "origin"])
        for i in db.scalars(select(Incident).where(Incident.origin == origin)):
            w.writerow([i.ref, i.title, i.severity, i.risk_score, i.status, len(i.events), i.first_event_at, i.last_event_at, i.origin])
    elif kind == "audits":
        w.writerow(["audit_id", "kind", "target", "started_at", "score", "grade", "severity", "finding", "remediation", "origin"])
        for au in db.scalars(select(SecurityAudit).where(SecurityAudit.origin == origin)):
            for f in au.findings or [{}]:
                w.writerow([au.id, au.kind, au.target, au.started_at, au.score, au.grade, f.get("severity"),
                            f.get("title"), f.get("remediation"), au.origin])
    elif kind == "iocs":
        w.writerow(["value", "type", "category", "verified", "verdict", "occurrences", "first_seen", "last_seen", "source", "origin"])
        for i in db.scalars(select(IoC).where(IoC.origin == origin)):
            w.writerow([i.value, i.ioc_type, i.category, i.verified, i.verdict, i.occurrences, i.first_seen, i.last_seen, i.source, i.origin])
    else:
        raise ValueError(f"unknown csv kind {kind}")
    return out.getvalue()


def save_report(db: Session, kind: str, fmt: str, origin: str, author: str, incident_id: int | None = None) -> Report:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if fmt == "pdf":
        data = build_pdf(db, kind, origin, author, incident_id)
    else:
        data = build_csv(db, kind, origin).encode()
    path = Path(REPORT_DIR) / f"nexus-{origin}-{kind}-{stamp}.{fmt}"
    path.write_bytes(data)
    titles = {"executive": "Executive security report", "assets": "Asset inventory", "audits": "Audit results",
              "threats": "Threat summary", "incident": "Incident timeline", "risk": "Risk assessment",
              "alerts": "Alert export", "incidents": "Incident export", "iocs": "IoC export"}
    rep = Report(origin=origin, title=titles.get(kind, kind), kind=kind, format=fmt, created_by=author, path=str(path),
                 size=len(data), params={"incident_id": incident_id} if incident_id else {})
    db.add(rep)
    db.commit()
    return rep


def report_to_dict(r: Report) -> dict:
    return {"id": r.id, "title": r.title, "kind": r.kind, "format": r.format, "created_at": r.created_at,
            "created_by": r.created_by, "size": r.size, "origin": r.origin, "params": r.params}
