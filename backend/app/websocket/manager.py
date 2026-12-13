"""WebSocket hub. Thread-safe publish from sync service code.

Channels: traffic, alerts, incidents, scans, audits, fim, honeypot, topology, system
Message envelope: {"channel": str, "type": str, "origin": "demo"|"live", "data": {...}, "ts": iso}
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

from fastapi import WebSocket

from app.core.logging import get_logger

logger = get_logger("ws")


class ConnectionManager:
    def __init__(self) -> None:
        self._clients: dict[WebSocket, set[str]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, ws: WebSocket, channels: set[str]) -> None:
        await ws.accept()
        self._clients[ws] = channels or {"*"}

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.pop(ws, None)

    def subscribe(self, ws: WebSocket, channels: set[str]) -> None:
        if ws in self._clients:
            self._clients[ws] = channels or {"*"}

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def _broadcast(self, message: dict) -> None:
        text = json.dumps(message, default=str)
        dead = []
        for ws, chans in list(self._clients.items()):
            if "*" in chans or message["channel"] in chans:
                try:
                    await ws.send_text(text)
                except Exception:
                    dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    def publish(self, channel: str, type_: str, data: dict, origin: str = "live") -> None:
        msg = {"channel": channel, "type": type_, "origin": origin, "data": data,
               "ts": datetime.now(timezone.utc).isoformat()}
        if not self._clients or self._loop is None:
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self._loop:
            self._loop.create_task(self._broadcast(msg))
        else:
            asyncio.run_coroutine_threadsafe(self._broadcast(msg), self._loop)


manager = ConnectionManager()
