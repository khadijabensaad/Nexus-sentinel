"""NEXUS SENTINEL — FastAPI application entry point."""
from __future__ import annotations

import asyncio
import contextlib
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api.routes import ai, assets, audits, auth, dashboard, incidents, modules, system, traffic
from app.core.config import get_settings
from app.core.logging import get_logger, log, setup_logging
from app.core.security import decode_token, hash_password
from app.database.session import SessionLocal, init_db
from app.models import Role, User
from app.services.mode import get_mode
from app.services.traffic_monitor.pipeline import pipelines
from app.websocket.manager import manager

logger = get_logger("nexus")
ROLES = {"admin": "Full control incl. configuration and users", "analyst": "Run scans/audits, manage incidents",
         "viewer": "Read-only access"}


def bootstrap() -> None:
    s = get_settings()
    init_db()
    db = SessionLocal()
    try:
        for name, desc in ROLES.items():
            if not db.scalar(select(Role).where(Role.name == name)):
                db.add(Role(name=name, description=desc))
        db.commit()
        if not db.scalar(select(User).limit(1)):
            admin_role = db.scalar(select(Role).where(Role.name == "admin"))
            db.add(User(email=s.admin_email.lower(), full_name="Administrator",
                        password_hash=hash_password(s.admin_password), role_id=admin_role.id))
            db.commit()
            log(logger, "bootstrap admin created", email=s.admin_email)
        if s.seed_demo_data:
            from app.services.demo.seed import seed_demo

            seed_demo(db)
    finally:
        db.close()


async def _ticker(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    while not stop.is_set():
        for p in pipelines.values():
            try:
                await loop.run_in_executor(None, p.tick)
            except Exception as exc:  # keep the loop alive
                log(logger, "pipeline tick failed", level=40, origin=p.origin, error=str(exc))
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=1.0)


async def _fim_loop(stop: asyncio.Event) -> None:
    from app.services.file_integrity.service import check_all

    s = get_settings()
    loop = asyncio.get_running_loop()
    while not stop.is_set():
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=s.fim_interval_s)
        if stop.is_set():
            break

        def _run():
            db = SessionLocal()
            try:
                check_all(db)
            finally:
                db.close()

        with contextlib.suppress(Exception):
            await loop.run_in_executor(None, _run)


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    setup_logging()
    bootstrap()
    manager.bind_loop(asyncio.get_running_loop())
    stop = asyncio.Event()
    tasks, syslog_transport = [], None
    if s.run_background_tasks:
        tasks.append(asyncio.create_task(_ticker(stop)))
        tasks.append(asyncio.create_task(_fim_loop(stop)))
        db = SessionLocal()
        mode = get_mode(db)
        db.close()
        from app.services.demo.simulator import simulator

        simulator.start()  # demo traffic is generated continuously; it is only *shown* in Demo Mode
        log(logger, "background services started", mode=mode)
        if s.syslog_enabled:
            from app.services.syslog.server import start_server

            try:
                syslog_transport = await start_server(s.syslog_host, s.syslog_port)
            except OSError as exc:
                log(logger, "syslog collector could not bind", level=30, error=str(exc))
    yield
    stop.set()
    for t in tasks:
        t.cancel()
    if syslog_transport:
        syslog_transport.close()
    from app.services.honeypot.service import honeypot

    await honeypot.stop()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="NEXUS SENTINEL API", version="1.0.0", lifespan=lifespan,
                  description="AI-powered network security & intelligence platform. All active modules are restricted "
                              "to explicitly authorized scopes.",
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url="/api/redoc")
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_list, allow_credentials=True,
                       allow_methods=["*"], allow_headers=["*"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # safe error handling: no stack traces to clients
        log(logger, "unhandled error", level=40, path=request.url.path, error=repr(exc))
        return JSONResponse(status_code=500, content={"detail": "Internal error. The event was logged for the administrator."})

    for r in (auth, system, dashboard, assets, audits, traffic, ai, incidents, modules):
        app.include_router(r.router, prefix=s.api_prefix)

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket, token: str = Query(...), channels: str = Query("*")):
        try:
            decode_token(token)
        except jwt.PyJWTError:
            await ws.close(code=4401)
            return
        await manager.connect(ws, set(channels.split(",")))
        try:
            while True:
                msg = await ws.receive_text()
                if msg.startswith("subscribe:"):
                    manager.subscribe(ws, set(msg.split(":", 1)[1].split(",")))
                elif msg == "ping":
                    await ws.send_text('{"channel":"system","type":"pong"}')
        except WebSocketDisconnect:
            manager.disconnect(ws)

    return app


app = create_app()
