from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class OriginMixin:
    """Every operational record states where it came from: 'demo' or 'live'.

    Demo and live records are never mixed silently; queries filter on origin.
    """

    origin: Mapped[str] = mapped_column(String(8), index=True, default="live")


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
