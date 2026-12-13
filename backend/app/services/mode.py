"""Demo / Live mode. The active mode decides which origin the API reads from."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AppSetting

_cache: dict[str, str] = {}


def get_mode(db: Session) -> str:
    if "mode" in _cache:
        return _cache["mode"]
    row = db.get(AppSetting, "mode")
    mode = row.value if row else get_settings().default_mode
    _cache["mode"] = mode
    return mode


def set_mode(db: Session, mode: str) -> str:
    if mode not in ("demo", "live"):
        raise ValueError("mode must be 'demo' or 'live'")
    row = db.get(AppSetting, "mode")
    if row:
        row.value = mode
    else:
        db.add(AppSetting(key="mode", value=mode))
    db.commit()
    _cache["mode"] = mode
    return mode


def reset_cache() -> None:
    _cache.clear()
