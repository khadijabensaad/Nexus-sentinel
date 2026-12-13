"""PDF tool 15 — IoC extractor with optional reputation lookups.

Extracts IPv4/IPv6, domains, URLs, e-mails and MD5/SHA-1/SHA-256 hashes from
raw logs (handles defanged forms like hxxp:// and 1.2.3[.]4).

Verification model:
  verified=True  only when a reputation source returned a verdict (local
                 blocklist, AbuseIPDB, VirusTotal).
  verified=False everything else: an extracted string is an *unverified*
                 indicator until a source vouches for it.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import IoC
from app.services.dns_monitor.analyzer import load_blocklist
from app.services.events import emit_alert

RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "ipv6": re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I),
}
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
FILE_EXT = {"log", "txt", "exe", "dll", "py", "js", "json", "conf", "cfg", "ini", "php", "html", "htm", "sh", "bin", "tmp"}


def refang(text: str) -> str:
    return (text.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
            .replace("[@]", "@").replace(" dot ", "."))


def categorize(value: str, kind: str) -> str:
    if kind in ("ipv4", "ipv6"):
        ip = ipaddress.ip_address(value)
        if ip.is_loopback:
            return "loopback"
        if any(ip in n for n in _INTERNAL_NETS if n.version == ip.version):
            return "internal"
        if any(ip in n for n in _DOC_NETS if n.version == ip.version):
            return "documentation"  # RFC 5737 / 3849 test ranges (used by demo data)
        if ip.is_reserved or ip.is_multicast or ip.is_link_local or not ip.is_global:
            return "reserved"
        return "external"
    if kind in ("md5", "sha1", "sha256"):
        return "file-hash"
    if kind == "url":
        return "network-url"
    if kind == "email":
        return "email"
    return "domain"


def extract(text: str) -> list[dict]:
    text = refang(text)
    found: dict[tuple[str, str], int] = {}
    consumed = text
    for kind in ("url", "email", "sha256", "sha1", "md5", "ipv4", "ipv6", "domain"):
        for m in RX[kind].finditer(consumed):
            v = m.group(0).rstrip(".,;)]")
            if kind == "ipv6":
                try:
                    ipaddress.IPv6Address(v)
                except ValueError:
                    continue
            if kind == "domain":
                tld = v.rsplit(".", 1)[-1].lower()
                if tld in FILE_EXT or v.replace(".", "").isdigit():
                    continue
                v = v.lower()
            key = (kind, v)
            found[key] = found.get(key, 0) + 1
        if kind in ("url", "email", "sha256", "sha1"):
            consumed = RX[kind].sub(" ", consumed)  # avoid re-matching parts as domains / shorter hashes
    return [{"value": v, "type": k, "category": categorize(v, k), "occurrences": n} for (k, v), n in found.items()]


def reputation(value: str, kind: str) -> dict:
    """Query configured sources. Returns {verdict, sources:[...]} or {} when nothing vouched."""
    s = get_settings()
    sources = []
    if value.lower() in load_blocklist():
        sources.append({"source": "local-blocklist", "verdict": "malicious"})
    if kind == "ipv4" and s.abuseipdb_api_key:
        try:
            r = httpx.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90},
                          headers={"Key": s.abuseipdb_api_key, "Accept": "application/json"}, timeout=8)
            d = r.json().get("data", {})
            score = d.get("abuseConfidenceScore", 0)
            sources.append({"source": "abuseipdb", "score": score,
                            "verdict": "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"})
        except (httpx.HTTPError, ValueError) as exc:
            sources.append({"source": "abuseipdb", "error": type(exc).__name__})
    if s.virustotal_api_key and kind in ("ipv4", "domain", "md5", "sha1", "sha256"):
        path = {"ipv4": "ip_addresses", "domain": "domains"}.get(kind, "files")
        try:
            r = httpx.get(f"https://www.virustotal.com/api/v3/{path}/{value}",
                          headers={"x-apikey": s.virustotal_api_key}, timeout=8)
            if r.status_code == 200:
                st = r.json()["data"]["attributes"]["last_analysis_stats"]
                sources.append({"source": "virustotal", "malicious": st.get("malicious", 0),
                                "verdict": "malicious" if st.get("malicious", 0) >= 3 else
                                "suspicious" if st.get("malicious", 0) else "clean"})
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            sources.append({"source": "virustotal", "error": type(exc).__name__})
    verdicts = [x["verdict"] for x in sources if "verdict" in x]
    if not verdicts:
        return {"sources": sources}
    rank = {"malicious": 3, "suspicious": 2, "clean": 1}
    return {"verdict": max(verdicts, key=rank.get), "sources": sources}


def internal_hosts_near(value: str, lines: list[str]) -> str | None:
    """First internal (RFC 1918) IPv4 on a log line mentioning the indicator — the local host involved."""
    for line in lines:
        if value.lower() in line.lower():
            for m in RX["ipv4"].finditer(line):
                ip = m.group(0)
                if ip != value and categorize(ip, "ipv4") == "internal":
                    return ip
    return None


def ioc_to_dict(i: IoC) -> dict:
    return {"id": i.id, "value": i.value, "type": i.ioc_type, "category": i.category, "source": i.source,
            "first_seen": i.first_seen, "last_seen": i.last_seen, "occurrences": i.occurrences,
            "verified": i.verified, "verdict": i.verdict, "reputation": i.reputation, "origin": i.origin}


def ingest_text(db: Session, text: str, source: str, origin: str, lookup: bool = True,
                ts: datetime | None = None) -> list[IoC]:
    items = extract(text)
    now = ts or datetime.now(timezone.utc)
    stored = []
    for it in items:
        row = db.scalar(select(IoC).where(IoC.origin == origin, IoC.value == it["value"]))
        if row:
            row.occurrences += it["occurrences"]
            row.last_seen = now
        else:
            row = IoC(origin=origin, value=it["value"], ioc_type=it["type"], category=it["category"], source=source,
                      occurrences=it["occurrences"], first_seen=now, last_seen=now)
            db.add(row)
        if lookup and it["category"] not in ("internal", "loopback", "reserved"):
            rep = reputation(it["value"], it["type"])
            row.reputation = rep
            if "verdict" in rep:
                row.verified, row.verdict = True, rep["verdict"]
        stored.append(row)
    db.commit()
    lines = refang(text).splitlines()
    for row in stored:
        if row.verified and row.verdict == "malicious":
            internal = internal_hosts_near(row.value, lines)
            context = f" Seen with internal host {internal}." if internal else ""
            emit_alert(db, origin=origin, module="ioc", event_type="ioc_match", severity="high",
                       title=f"Known-malicious indicator found: {row.value}",
                       description=f"Verified by {', '.join(s['source'] for s in row.reputation.get('sources', []) if 'verdict' in s)} "
                                   f"in source '{source}'.{context}",
                       src_ip=internal or (row.value if row.ioc_type == "ipv4" else None),
                       dst_ip=row.value if (internal and row.ioc_type == "ipv4") else None, indicator=row.value, ts=now)
    return stored
