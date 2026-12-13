"""Application configuration loaded from environment variables (.env supported).

Secrets are never hard-coded: JWT_SECRET and ADMIN_PASSWORD must be supplied
through the environment in any non-development deployment.
"""
from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "NEXUS SENTINEL"
    environment: str = Field("development", description="development | production | test")
    api_prefix: str = "/api"

    # Database: PostgreSQL in production, SQLite allowed for dev/test only.
    database_url: str = f"sqlite:///{BASE_DIR / 'nexus_dev.db'}"

    # Auth
    jwt_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 60 * 8
    admin_email: str = "admin@nexus.local"
    admin_password: str = "ChangeMe!2026"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080"  # comma-separated

    # Default operating mode on first start: "demo" or "live".
    default_mode: str = "demo"
    seed_demo_data: bool = True
    run_background_tasks: bool = True

    # ---- Authorized scope -------------------------------------------------
    # Comma-separated CIDRs / hostnames that active modules may touch.
    # Nothing outside this list can ever be scanned or audited.
    scan_allowlist: str = "127.0.0.1/32,localhost"
    lab_allowlist: str = "127.0.0.1/32"  # stricter scope for lab-only tools (firewall mapper)

    # Rate limits / safe defaults
    scan_max_hosts: int = 256
    scan_max_ports: int = 1024
    scan_concurrency: int = 64
    scan_delay_ms: int = 5
    scan_timeout_s: float = 0.8
    scans_per_minute: int = 6
    http_audit_requests_per_second: float = 5.0
    dir_enum_max_words: int = 60

    # Syslog collector (UDP 5514 by default: 514 requires elevated privileges)
    syslog_enabled: bool = False
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 5514

    # Honeypot: localhost only by default; never exposed to production by default.
    honeypot_host: str = "127.0.0.1"
    honeypot_ports: str = "2222:ssh,8081:http,2323:telnet"

    # File integrity monitor
    fim_allowed_roots: str = str(BASE_DIR / "fim_sandbox")
    fim_interval_s: int = 60

    # Packet capture inside the backend process (requires root / Npcap admin).
    capture_enabled: bool = False
    capture_interface: str | None = None

    # Sensor agent shared token (sensor -> backend ingestion)
    sensor_token: str = Field(default_factory=lambda: secrets.token_urlsafe(32))

    # ML
    model_dir: str = str(BASE_DIR / "app" / "ml" / "models")
    dataset_dir: str = str(BASE_DIR / "app" / "ml" / "datasets")

    # Threat intel providers (optional)
    abuseipdb_api_key: str | None = None
    virustotal_api_key: str | None = None
    local_blocklist_path: str = str(BASE_DIR / "app" / "services" / "ioc_extractor" / "blocklist.txt")

    # Assistant LLM provider (optional): "none" | "anthropic"
    llm_provider: str = "none"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-sonnet-4-5"

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def honeypot_services(self) -> list[tuple[int, str]]:
        out = []
        for part in self.honeypot_ports.split(","):
            if ":" in part:
                port, kind = part.split(":", 1)
                out.append((int(port), kind.strip()))
        return out

    @property
    def fim_roots(self) -> list[Path]:
        return [Path(p).expanduser().resolve() for p in self.fim_allowed_roots.split(",") if p.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
