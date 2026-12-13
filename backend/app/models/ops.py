"""File integrity, honeypot, IoC, reports and secure-channel models."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base
from app.models.base import OriginMixin, utcnow


class FIMPath(OriginMixin, Base):
    __tablename__ = "fim_paths"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    path: Mapped[str] = mapped_column(String(1024))
    recursive: Mapped[bool] = mapped_column(Boolean, default=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    baseline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_check: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records: Mapped[list["FileIntegrityRecord"]] = relationship(back_populates="monitored", cascade="all, delete-orphan")


class FileIntegrityRecord(Base):
    """Baseline entry: hash and metadata only. File contents are never stored."""

    __tablename__ = "file_integrity_records"
    __table_args__ = (UniqueConstraint("path_id", "file_path", name="uq_fim_file"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("fim_paths.id", ondelete="CASCADE"), index=True)
    file_path: Mapped[str] = mapped_column(String(1024))
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    size: Mapped[int] = mapped_column(Integer, default=0)
    mtime: Mapped[float] = mapped_column(Float, default=0)
    status: Mapped[str] = mapped_column(String(16), default="ok")  # ok | modified | deleted | new
    baseline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    monitored: Mapped[FIMPath] = relationship(back_populates="records")


class FIMEvent(OriginMixin, Base):
    __tablename__ = "fim_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    path_id: Mapped[int | None] = mapped_column(ForeignKey("fim_paths.id", ondelete="SET NULL"), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024))
    change: Mapped[str] = mapped_column(String(16), index=True)  # modified | deleted | created
    old_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    new_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True)


class HoneypotSession(OriginMixin, Base):
    __tablename__ = "honeypot_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(16), index=True)
    port: Mapped[int] = mapped_column(Integer)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    interactions: Mapped[list] = mapped_column(JSON, default=list)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True)


class IoC(OriginMixin, Base):
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("origin", "value", name="uq_ioc_origin_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16), index=True)  # ipv4 ipv6 domain url md5 sha1 sha256 email
    category: Mapped[str] = mapped_column(String(32), default="unclassified")
    source: Mapped[str] = mapped_column(String(128), default="log")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    verified: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    verdict: Mapped[str] = mapped_column(String(16), default="unknown")  # malicious suspicious clean unknown
    reputation: Mapped[dict] = mapped_column(JSON, default=dict)


class Report(OriginMixin, Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(32))  # executive assets audits threats incident risk
    format: Mapped[str] = mapped_column(String(8))  # pdf csv
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    created_by: Mapped[str] = mapped_column(String(255))
    path: Mapped[str] = mapped_column(String(1024))
    size: Mapped[int] = mapped_column(Integer, default=0)
    params: Mapped[dict] = mapped_column(JSON, default=dict)


class SensorSession(Base):
    """Encrypted sensor channel sessions (X25519 + HKDF + AES-GCM)."""

    __tablename__ = "sensor_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    sensor_name: Mapped[str] = mapped_column(String(128))
    peer_fingerprint: Mapped[str] = mapped_column(String(64))
    key_b64: Mapped[str] = mapped_column(Text)  # derived session key, server side only
    established_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    messages: Mapped[int] = mapped_column(Integer, default=0)
    last_counter: Mapped[int] = mapped_column(Integer, default=-1)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)


class ChannelMessage(Base):
    """Analyst secure-channel messages. End-to-end encrypted in the browser
    (PBKDF2 room key + AES-GCM); the server only ever stores ciphertext."""

    __tablename__ = "channel_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    sender: Mapped[str] = mapped_column(String(255))
    room: Mapped[str] = mapped_column(String(64), default="soc", index=True)
    nonce_b64: Mapped[str] = mapped_column(String(64))
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(String(64))  # fingerprint of the room key, not the key
