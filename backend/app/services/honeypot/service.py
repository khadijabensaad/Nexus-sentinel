"""PDF tool 14 — Low-interaction TCP honeypot (isolated by default).

Emulates SSH, HTTP and Telnet banners and logs every interaction. It never
executes commands, never forwards traffic and binds to 127.0.0.1 unless the
operator explicitly sets HONEYPOT_HOST to a lab interface.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.logging import get_logger, log
from app.database.session import SessionLocal
from app.models import HoneypotSession
from app.services.events import emit_alert
from app.websocket.manager import manager

logger = get_logger("honeypot")
MAX_BYTES = 8192
IDLE_TIMEOUT = 30

FAKE_FS = "bin  boot  dev  etc  home  lib  opt  root  srv  tmp  usr  var"


def _now():
    return datetime.now(timezone.utc)


class HoneypotManager:
    def __init__(self):
        self.servers: dict[int, asyncio.base_events.Server] = {}
        self.services: dict[int, str] = {}

    @property
    def running(self) -> bool:
        return bool(self.servers)

    def status(self) -> dict:
        s = get_settings()
        return {"running": self.running, "host": s.honeypot_host,
                "services": [{"port": p, "service": k, "listening": p in self.servers} for p, k in s.honeypot_services],
                "isolation": "localhost only" if s.honeypot_host in ("127.0.0.1", "::1", "localhost")
                else f"bound to {s.honeypot_host} — ensure this is an isolated lab interface"}

    async def start(self) -> dict:
        s = get_settings()
        for port, kind in s.honeypot_services:
            if port in self.servers:
                continue
            try:
                srv = await asyncio.start_server(lambda r, w, k=kind, p=port: self._handle(r, w, k, p),
                                                 s.honeypot_host, port)
                self.servers[port], self.services[port] = srv, kind
            except OSError as exc:
                log(logger, "honeypot port unavailable", port=port, error=str(exc))
        return self.status()

    async def stop(self) -> dict:
        for srv in self.servers.values():
            srv.close()
        self.servers.clear()
        return self.status()

    async def _read(self, reader, n=1024) -> bytes:
        try:
            return await asyncio.wait_for(reader.read(n), timeout=IDLE_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError):
            return b""

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, kind: str, port: int):
        peer = writer.get_extra_info("peername") or ("?", 0)
        interactions: list[dict] = []
        total = 0

        def rec(direction: str, data: str):
            interactions.append({"t": _now().isoformat(), "dir": direction, "data": data[:500]})

        try:
            if kind == "ssh":
                writer.write(b"SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n")
                await writer.drain()
                data = await self._read(reader)
                total += len(data)
                rec("in", data.decode("latin-1", "replace"))
            elif kind == "http":
                data = await self._read(reader, 4096)
                total += len(data)
                text = data.decode("latin-1", "replace")
                rec("in", text)
                body = b"<html><head><title>Router Admin</title></head><body><form>User <input name=u> Pass <input name=p type=password></form></body></html>"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.35\r\nContent-Type: text/html\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                await writer.drain()
            else:  # telnet-like shell emulation
                writer.write(b"\r\nUbuntu 16.04 LTS\r\nlogin: ")
                await writer.drain()
                user = (await self._read(reader)).decode("latin-1", "replace").strip()
                rec("in", f"login: {user}")
                writer.write(b"Password: ")
                await writer.drain()
                pw = (await self._read(reader)).decode("latin-1", "replace").strip()
                rec("in", f"password: {'*' * len(pw)} (len {len(pw)})")  # never store submitted passwords
                writer.write(b"\r\nLast login: Mon Mar  3 09:12:44 2026\r\n$ ")
                await writer.drain()
                for _ in range(20):
                    cmd = (await self._read(reader)).decode("latin-1", "replace").strip()
                    if not cmd:
                        break
                    total += len(cmd)
                    rec("in", cmd)
                    if cmd in ("exit", "logout") or total > MAX_BYTES:
                        break
                    reply = {"ls": FAKE_FS, "whoami": "root", "id": "uid=0(root) gid=0(root) groups=0(root)",
                             "uname -a": "Linux srv01 4.4.0-210-generic x86_64 GNU/Linux", "pwd": "/root"}.get(cmd, f"{cmd.split()[0]}: command not found")
                    writer.write(reply.encode() + b"\r\n$ ")
                    await writer.drain()
        except ConnectionError:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
        await asyncio.get_running_loop().run_in_executor(None, record_session, kind, port, peer[0], peer[1],
                                                         interactions, total, "live")


def record_session(kind: str, port: int, src_ip: str, src_port: int, interactions: list[dict], total: int,
                   origin: str, ts: datetime | None = None) -> int:
    db = SessionLocal()
    try:
        ts = ts or _now()
        sess = HoneypotSession(origin=origin, service=kind, port=port, src_ip=src_ip, src_port=src_port,
                               started_at=ts, ended_at=ts, bytes_in=total, interactions=interactions)
        db.add(sess)
        db.commit()
        cmds = [i["data"] for i in interactions if i["dir"] == "in"]
        sev = "high" if len(cmds) >= 3 else "medium"
        alert, _ = emit_alert(db, origin=origin, module="honeypot", event_type="honeypot_interaction", severity=sev,
                              title=f"Honeypot {kind.upper()} interaction from {src_ip}",
                              description=f"{len(cmds)} input(s) captured on decoy port {port}. "
                                          + (f"First: {cmds[0][:120]!r}" if cmds else "Connection only."),
                              src_ip=src_ip, indicator=src_ip, ts=ts, data={"session_id": sess.id})
        sess.alert_id = alert.id
        db.commit()
        manager.publish("honeypot", "session", {"id": sess.id, "service": kind, "src_ip": src_ip,
                                                "inputs": len(cmds), "ts": ts}, origin)
        return sess.id
    finally:
        db.close()


honeypot = HoneypotManager()
