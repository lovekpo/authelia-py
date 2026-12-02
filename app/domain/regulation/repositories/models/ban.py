from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database import Base, BigIntPK


class RegulationBan(Base):
    """A ban an administrator placed by hand (``storage bans add``)."""

    __tablename__ = "regulation_bans"
    __table_args__ = (Index("ix_regulation_bans_subject", "kind", "subject"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(8))  # "user" | "ip"
    subject: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)


class RegulationReset(Base):
    """Failures up to ``reset_at`` no longer count towards an automatic ban."""

    __tablename__ = "regulation_resets"

    kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    subject: Mapped[str] = mapped_column(String(100), primary_key=True)
    reset_at: Mapped[datetime] = mapped_column(DateTime)
