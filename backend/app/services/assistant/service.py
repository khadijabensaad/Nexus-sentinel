"""AI Security Assistant — retrieval-grounded answers over platform data.

Architecture:
  1. intent detection (keyword rules) + entity extraction (IP, INC-ref, audit id)
  2. retrieval: queries the database for the facts the intent needs
  3. composition: a deterministic, template-based answer built ONLY from the
     retrieved facts, with references (incident/asset/audit ids) and an explicit
     uncertainty statement
  4. optional LLM rephrasing (LLM_PROVIDER=anthropic): the LLM receives the
     retrieved facts and is instructed not to add findings. If it fails, the
     grounded template answer is returned unchanged.

The assistant is read-only: it never executes scans or changes state. Any
suggested action is returned as a proposal for the analyst to approve.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AIPrediction, Asset, Incident, SecurityAlert, SecurityAudit
from app.services.risk_engine.engine import asset_risk, global_risk

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
INC_RE = re.compile(r"\bINC-\d{4}-\d{4}\b", re.I)

INTENTS = [
    ("investigate_first", re.compile(r"(investigate first|prioriti|where (do|should) i start|what should i (do|look))", re.I)),
    ("highest_risk", re.compile(r"(highest|most|top).*(risk|dangerous|exposed)|riskiest", re.I)),
    ("anomalies", re.compile(r"anomal|unusual|ai detect|machine learning|model", re.I)),
    ("explain_audit", re.compile(r"audit|header|tls|ssl|certificate", re.I)),
    ("incident_cause", re.compile(r"(caus|why).*(alert|incident)|INC-\d", re.I)),
    ("why_suspicious", re.compile(r"(why|suspicious|critical|explain).*(device|host|asset|\d+\.\d+\.\d+\.\d+)|\d+\.\d+\.\d+\.\d+", re.I)),
    ("summary", re.compile(r"summar|overview|status|what.*happen", re.I)),
]


def _ref(kind: str, id_: int, label: str) -> dict:
    return {"type": kind, "id": id_, "label": label}


def _find_asset(db: Session, q: str, origin: str) -> Asset | None:
    m = IP_RE.search(q)
    if m:
        return db.scalar(select(Asset).where(Asset.origin == origin, Asset.ip == m.group(0)))
    for a in db.scalars(select(Asset).where(Asset.origin == origin)):
        for name in (a.label, a.hostname):
            if name and name.lower() in q.lower():
                return a
    return None


def _open_incidents(db: Session, origin: str) -> list[Incident]:
    return list(db.scalars(select(Incident).where(Incident.origin == origin,
                                                  Incident.status.in_(("open", "investigating", "contained")))
                           .order_by(Incident.risk_score.desc())))


def answer_why_suspicious(db, q, origin):
    a = _find_asset(db, q, origin)
    if not a:
        return ("I could not identify which device you mean. Mention its IP address or hostname "
                "(for example: 'Why is 10.10.20.45 suspicious?').", [], "No matching asset in the inventory.")
    r = asset_risk(db, a)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.asset_id == a.id)
                        .order_by(SecurityAlert.ts.desc()).limit(6)).all()
    incs = [i for i in _open_incidents(db, origin) if a in i.assets]
    lines = [f"**{a.label or a.hostname or a.ip}** ({a.ip}, {a.device_type}) is currently **{a.status}** "
             f"with a risk score of **{r['score']}/100**."]
    if r["factors"]:
        lines.append("Contributing factors:")
        lines += [f"- {f['factor']} (+{f['points']})" for f in r["factors"]]
    if alerts:
        lines.append("Most recent evidence:")
        lines += [f"- {al.ts:%H:%M} [{al.module}] {al.title} ({al.severity}{', ×' + str(al.count) if al.count > 1 else ''})"
                  for al in alerts]
    refs = [_ref("asset", a.id, a.ip)] + [_ref("incident", i.id, i.ref) for i in incs] + [_ref("alert", al.id, al.title) for al in alerts[:3]]
    unc = ("No alerts are linked to this asset in the last 24 h; its status may come from exposed services or "
           "authorization state only." if not alerts else
           "Alerts are signals, not proof of compromise. Validate on the host before containment.")
    return "\n".join(lines), refs, unc


def answer_incident_cause(db, q, origin):
    m = INC_RE.search(q)
    inc = db.scalar(select(Incident).where(Incident.ref == m.group(0).upper())) if m else None
    if inc is None:
        incs = _open_incidents(db, origin)
        inc = incs[0] if incs else None
    if inc is None:
        return "There is no open incident to explain right now.", [], "No incidents in the current mode."
    lines = [f"**{inc.ref} — {inc.title}** ({inc.severity}, risk {inc.risk_score}/100, {inc.status}).", inc.summary, "",
             "Timeline and why each event was correlated:"]
    for e in inc.events:
        lines.append(f"- {e.alert.ts:%Y-%m-%d %H:%M} [{e.alert.module}] {e.alert.title} — _{e.reason}_")
    if inc.recommended_actions:
        lines += ["", "Recommended next steps (proposals — nothing is executed automatically):"]
        lines += [f"- {a}" for a in inc.recommended_actions[:4]]
    refs = [_ref("incident", inc.id, inc.ref)] + [_ref("asset", a.id, a.ip) for a in inc.assets]
    return "\n".join(lines), refs, "The correlation is rule-based (shared entity within 30 minutes); it shows co-occurrence, not confirmed causality."


def answer_highest_risk(db, q, origin):
    gr = global_risk(db, origin)
    assets = db.scalars(select(Asset).where(Asset.origin == origin).order_by(Asset.risk_score.desc()).limit(5)).all()
    if not assets:
        return "No assets have been discovered yet in this mode.", [], "Run a discovery scan first."
    lines = [f"Global risk is **{gr['score']}/100**. Highest-risk assets:"]
    for a in assets:
        lines.append(f"- **{a.label or a.hostname or a.ip}** ({a.ip}) — {a.risk_score}/100, {a.status}")
    return "\n".join(lines), [_ref("asset", a.id, a.ip) for a in assets], "Scores reflect the last 24 h of alerts plus exposure; a quiet but critical server can still matter more."


def answer_anomalies(db, q, origin):
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    preds = db.scalars(select(AIPrediction).where(AIPrediction.origin == origin, AIPrediction.is_anomaly.is_(True),
                                                  AIPrediction.ts >= since).order_by(AIPrediction.score.desc()).limit(6)).all()
    total = db.scalar(select(AIPrediction.id).where(AIPrediction.origin == origin).limit(1))
    if not preds:
        return ("No anomalies were flagged by the model in the last 24 h." if total else
                "The anomaly model has not scored any traffic yet."), [], "Absence of anomalies is not absence of threats."
    lines = [f"{len(preds)} anomalous traffic window(s) in the last 24 h (highest first):"]
    for p in preds:
        why = "; ".join(f"{e['label']} {e['direction']} baseline (z={e['z']})" for e in p.explanation[:2])
        lines.append(f"- {p.ts:%H:%M} **{p.host_ip}** score {p.score:.2f} — {why}")
    return "\n".join(lines), [_ref("asset", p.asset_id, p.host_ip) for p in preds if p.asset_id], \
        f"Scores come from Isolation Forest {preds[0].model_version}; see AI Threat Detection for its measured precision/recall."


def answer_explain_audit(db, q, origin):
    m = re.search(r"audit\s*#?(\d+)", q, re.I)
    au = db.get(SecurityAudit, int(m.group(1))) if m else db.scalar(
        select(SecurityAudit).where(SecurityAudit.origin == origin, SecurityAudit.status == "completed")
        .order_by(SecurityAudit.started_at.desc()).limit(1))
    if not au:
        return "No completed audit found.", [], "Run an audit from Security Audits."
    lines = [f"**Audit #{au.id} — {au.kind} on {au.target}**: score {au.score:.0f}/100 (grade {au.grade}).", au.summary or ""]
    for f in sorted(au.findings, key=lambda f: ["critical", "high", "medium", "low", "info"].index(f["severity"]))[:6]:
        lines.append(f"- **{f['severity']}** — {f['title']}: {f.get('detail', '')} → _{f.get('remediation', '')}_")
    return "\n".join(lines), [_ref("audit", au.id, f"{au.kind} {au.target}")], "Audit scores are heuristic maturity indicators, not compliance certifications."


def answer_investigate_first(db, q, origin):
    incs = _open_incidents(db, origin)
    if not incs:
        return "No open incidents. Review unacknowledged high-severity alerts next.", [], "Based on incident queue only."
    sev = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    incs.sort(key=lambda i: (-sev[i.severity], -i.risk_score))
    lines = ["Suggested investigation order (severity, then risk):"]
    for n, i in enumerate(incs[:5], 1):
        lines.append(f"{n}. **{i.ref}** {i.title} — {i.severity}, risk {i.risk_score}, {len(i.events)} events")
    top = incs[0]
    if top.recommended_actions:
        lines += ["", f"First step for {top.ref}: {top.recommended_actions[0]}"]
    return "\n".join(lines), [_ref("incident", i.id, i.ref) for i in incs[:5]], "Prioritization is mechanical; business context (which asset matters most) may change the order."


def answer_summary(db, q, origin):
    gr = global_risk(db, origin)
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == origin, SecurityAlert.ts >= since)).all()
    by_sev: dict[str, int] = {}
    for a in alerts:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    incs = _open_incidents(db, origin)
    lines = [f"Mode: **{origin}**. Global risk **{gr['score']}/100**.",
             f"Last 24 h: {len(alerts)} alerts ({', '.join(f'{v} {k}' for k, v in by_sev.items()) or 'none'}), "
             f"{len(incs)} open incident(s)."]
    if incs:
        lines.append(f"Most severe: **{incs[0].ref}** — {incs[0].title}.")
    return "\n".join(lines), [_ref("incident", i.id, i.ref) for i in incs[:3]], "Counts include deduplicated alerts once."


HANDLERS = {"why_suspicious": answer_why_suspicious, "incident_cause": answer_incident_cause,
            "highest_risk": answer_highest_risk, "anomalies": answer_anomalies, "explain_audit": answer_explain_audit,
            "investigate_first": answer_investigate_first, "summary": answer_summary}


def detect_intent(q: str) -> str | None:
    for name, rx in INTENTS:
        if rx.search(q):
            return name
    return None


def _llm_rephrase(question: str, grounded: str) -> str | None:
    s = get_settings()
    if s.llm_provider != "anthropic" or not s.anthropic_api_key:
        return None
    system = ("You are the NEXUS SENTINEL security assistant. Rewrite the FACTS into a clear answer to the question. "
              "Use only the FACTS. Do not add findings, numbers, hosts or recommendations that are not in the FACTS. "
              "Keep markdown lists. If the FACTS say something is uncertain, keep that.")
    try:
        r = httpx.post("https://api.anthropic.com/v1/messages", timeout=20,
                       headers={"x-api-key": s.anthropic_api_key, "anthropic-version": "2023-06-01"},
                       json={"model": s.anthropic_model, "max_tokens": 700, "system": system,
                             "messages": [{"role": "user", "content": f"QUESTION: {question}\n\nFACTS:\n{grounded}"}]})
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json().get("content", []))
    except (httpx.HTTPError, ValueError, KeyError):
        return None


def ask(db: Session, question: str, origin: str) -> dict:
    intent = detect_intent(question)
    if intent is None:
        return {"answer": ("I answer from NEXUS SENTINEL data only. Try:\n- Why is 10.10.20.45 suspicious?\n"
                           "- What caused INC-2026-0001?\n- Which assets have the highest risk?\n"
                           "- Summarize the latest network anomalies.\n- Explain the latest security audit.\n"
                           "- What should I investigate first?"),
                "intent": None, "references": [], "uncertainty": "Question not recognized.", "provider": "rules", "origin": origin}
    text, refs, unc = HANDLERS[intent](db, question, origin)
    provider = "rules"
    llm = _llm_rephrase(question, text)
    if llm:
        text, provider = llm, f"anthropic:{get_settings().anthropic_model}"
    return {"answer": text, "intent": intent, "references": refs, "uncertainty": unc, "provider": provider, "origin": origin}
