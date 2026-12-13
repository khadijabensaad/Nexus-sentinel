from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base
from app.models.base import OriginMixin, TimestampMixin, utcnow

DEVICE_TYPES = ("router", "switch", "firewall", "server", "computer", "vm", "iot", "cloud", "unknown")
ASSET_STATUSES = ("normal", "suspicious", "critical", "unknown", "offline")


class Asset(OriginMixin, TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("origin", "ip", name="uq_asset_origin_ip"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_type: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_guess: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    ports: Mapped[list["Port"]] = relationship(back_populates="asset", cascade="all, delete-orphan", lazy="selectin")
    interfaces: Mapped[list["NetworkInterface"]] = relationship(back_populates="asset", cascade="all, delete-orphan", lazy="selectin")


class NetworkInterface(Base):
    __tablename__ = "network_interfaces"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_up: Mapped[bool] = mapped_column(Boolean, default=True)
    asset: Mapped[Asset] = relationship(back_populates="interfaces")


class AssetLink(OriginMixin, Base):
    """Topology edge between two assets."""

    __tablename__ = "asset_links"
    __table_args__ = (UniqueConstraint("source_id", "target_id", name="uq_link_pair"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="ethernet")
    bandwidth_mbps: Mapped[float | None] = mapped_column(Float, nullable=True)


class Port(Base):
    __tablename__ = "ports"
    __table_args__ = (UniqueConstraint("asset_id", "port", "protocol", name="uq_port"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(4), default="tcp")
    state: Mapped[str] = mapped_column(String(16), default="open")
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    asset: Mapped[Asset] = relationship(back_populates="ports")
    service: Mapped["Service | None"] = relationship(back_populates="port", cascade="all, delete-orphan", uselist=False, lazy="joined")


class Service(Base):
    __tablename__ = "services"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    port_id: Mapped[int] = mapped_column(ForeignKey("ports.id", ondelete="CASCADE"), unique=True)
    name: Mapped[str] = mapped_column(String(64), default="unknown")
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    banner: Mapped[str | None] = mapped_column(Text, nullable=True)
    port: Mapped[Port] = relationship(back_populates="service")


class AssetHistory(Base):
    __tablename__ = "asset_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    event: Mapped[str] = mapped_column(String(64))
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class NetworkScan(OriginMixin, Base):
    __tablename__ = "network_scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    target: Mapped[str] = mapped_column(String(255))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String(255), nullable=True)


Index("ix_assets_origin_status", Asset.origin, Asset.status)
