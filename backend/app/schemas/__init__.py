"""Pydantic request schemas (input validation)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

EMAIL = r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z0-9-]{2,24}$"  # permissive: lab domains like .local are allowed


class LoginIn(BaseModel):
    email: str = Field(pattern=EMAIL, max_length=255)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    email: str = Field(pattern=EMAIL, max_length=255)
    full_name: str = Field("", max_length=255)
    password: str = Field(min_length=10, max_length=256)
    role: Literal["admin", "analyst", "viewer"] = "analyst"


class UserUpdate(BaseModel):
    full_name: str | None = None
    role: Literal["admin", "analyst", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = Field(None, min_length=10, max_length=256)


class ModeIn(BaseModel):
    mode: Literal["demo", "live"]


class DiscoveryIn(BaseModel):
    target: str = Field(min_length=1, max_length=64, description="CIDR or single host inside SCAN_ALLOWLIST")
    methods: list[Literal["ping", "tcp", "arp"]] = ["ping", "tcp", "arp"]


class PortScanIn(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    ports: str = Field("1-1024", max_length=512, description="e.g. 22,80,443 or 1-1024")
    protocol: Literal["tcp", "udp"] = "tcp"
    banners: bool = True


class AuditIn(BaseModel):
    kind: Literal["headers", "tls", "dir_enum", "password_policy", "firewall"]
    target: str = Field(min_length=1, max_length=512)
    params: dict = {}

    @field_validator("params")
    @classmethod
    def _limit(cls, v: dict) -> dict:
        if len(str(v)) > 20000:
            raise ValueError("params too large")
        return v


class AssetUpdate(BaseModel):
    label: str | None = Field(None, max_length=128)
    notes: str | None = Field(None, max_length=4000)
    is_authorized: bool | None = None
    device_type: Literal["router", "switch", "firewall", "server", "computer", "vm", "iot", "cloud", "unknown"] | None = None


class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "false_positive"] | None = None
    assignee: str | None = Field(None, max_length=255)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=8000)
    kind: Literal["note", "evidence"] = "note"
    evidence_ref: str | None = Field(None, max_length=512)


class FIMPathIn(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    recursive: bool = True


class IoCIn(BaseModel):
    text: str = Field(min_length=1, max_length=500_000)
    source: str = Field("manual upload", max_length=128)
    lookup: bool = True
    store: bool = True


class ReportIn(BaseModel):
    kind: Literal["executive", "assets", "audits", "threats", "incident", "risk", "alerts", "incidents", "iocs"]
    format: Literal["pdf", "csv"] = "pdf"
    incident_id: int | None = None


class AskIn(BaseModel):
    question: str = Field(min_length=2, max_length=1000)


class SyslogIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    message: str = Field(min_length=1, max_length=8000)


class ScoreIn(BaseModel):
    rows: list[dict] = Field(min_length=1, max_length=500)


class HandshakeIn(BaseModel):
    sensor_name: str = Field(min_length=1, max_length=120)
    sensor_pub: str = Field(min_length=40, max_length=64)
    token: str = Field(min_length=8, max_length=256)


class SensorMessageIn(BaseModel):
    session_id: str = Field(min_length=32, max_length=32)
    counter: int = Field(ge=0)
    nonce: str = Field(min_length=16, max_length=24)
    ciphertext: str = Field(min_length=16, max_length=4_000_000)


class ChannelMessageIn(BaseModel):
    room: str = Field("soc", min_length=1, max_length=64, pattern=r"^[a-z0-9\-]+$")
    nonce_b64: str = Field(min_length=16, max_length=24)
    ciphertext_b64: str = Field(min_length=16, max_length=20000)
    key_id: str = Field(min_length=8, max_length=64)
