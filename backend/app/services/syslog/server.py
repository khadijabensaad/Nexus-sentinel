"""PDF tool 8 — Minimal syslog collector (UDP) with regex alert rules.

Listens on 127.0.0.1:5514 by default (port 514 requires admin/root). Point lab
routers/firewalls at it, or POST messages to /api/traffic/syslog.
"""
from __future__ import annotations

import asyncio
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from app.core.logging import get_logger, log
from app.database.session import SessionLocal
from app.models import SyslogMessage
from app.services.events import emit_alert
from app.websocket.manager import manager

logger = get_logger("syslog")

PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.S)
RULES = [
    ("auth_failure", re.compile(r"(failed password|authentication failure|invalid user|login incorrect|FAILED LOGIN)", re.I), "medium"),
    ("firewall_drop", re.compile(r"\b(DROP|DENY|BLOCK(ED)?)\b.*\bSRC=", re.I), "low"),
    ("privilege", re.compile(r"(sudo: .*COMMAND=|su: .*session opened for user root)", re.I), "low"),
    ("critical", re.compile(r"(kernel panic|segfault|out of memory|attack|intrusion|malware)", re.I), "high"),
]


def parse(raw: str) -> tuple[int | None, int | None, str]:
    m = PRI_RE.match(raw.strip())
    if not m:
        return None, None, raw.strip()
    pri = int(m.group(1))
    return pri >> 3, pri & 7, m.group(2).strip()


class SyslogProcessor:
    def __init__(self, auth_threshold: int = 5, window_s: int = 120):
        self.auth: dict[str, deque] = defaultdict(deque)
        self.threshold, self.window = auth_threshold, window_s

    def match(self, message: str) -> tuple[str | None, str | None]:
        for name, rx, sev in RULES:
            if rx.search(message):
                return name, sev
        return None, None

    def process(self, host: str, raw: str, origin: str = "live", ts: datetime | None = None) -> SyslogMessage:
        facility, severity, msg = parse(raw)
        rule, sev = self.match(msg)
        ts = ts or datetime.now(timezone.utc)
        db = SessionLocal()
        try:
            row = SyslogMessage(origin=origin, ts=ts, host=host, facility=facility, severity=severity,
                                message=msg[:4000], matched_rule=rule)
            db.add(row)
            db.commit()
            manager.publish("traffic", "syslog", {"host": host, "message": msg[:300], "rule": rule, "ts": ts}, origin)
            if rule == "auth_failure":
                q = self.auth[host]
                now = time.time()
                q.append(now)
                while q and now - q[0] > self.window:
                    q.popleft()
                if len(q) >= self.threshold:
                    ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", msg)
                    emit_alert(db, origin=origin, module="syslog", event_type="syslog_auth_failure", severity="medium",
                               title=f"Repeated authentication failures on {host}",
                               description=f"{len(q)} failures in {self.window}s. Last: {msg[:200]}",
                               src_ip=ip.group(1) if ip else None, dst_ip=host, indicator=host, ts=ts)
                    q.clear()
            elif rule == "critical":
                emit_alert(db, origin=origin, module="syslog", event_type="syslog_critical", severity=sev,
                           title=f"Critical syslog event on {host}", description=msg[:500], dst_ip=host, ts=ts)
            return row
        finally:
            db.close()


processor = SyslogProcessor()


class _Protocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr) -> None:
        try:
            text = data.decode("utf-8", errors="replace")
            asyncio.get_running_loop().run_in_executor(None, processor.process, addr[0], text, "live")
        except Exception as exc:  # pragma: no cover
            log(logger, "syslog datagram error", level=40, error=str(exc))


async def start_server(host: str, port: int):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(_Protocol, local_addr=(host, port))
    log(logger, "syslog collector listening", host=host, port=port)
    return transport
