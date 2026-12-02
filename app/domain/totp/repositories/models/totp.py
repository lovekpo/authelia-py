from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.clock import utcnow
from app.infrastructure.database import Base, BigIntPK


class TOTPConfiguration(Base):
    __tablename__ = "totp_configurations"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    issuer: Mapped[str] = mapped_column(String(100))
    algorithm: Mapped[str] = mapped_column(String(6))
    digits: Mapped[int] = mapped_column(Integer)
    period: Mapped[int] = mapped_column(Integer)
    # AES-GCM ciphertext of the base32 secret (app.infrastructure.crypto).
    secret: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, server_default=func.now()
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)


class TOTPHistory(Base):
    """Time-steps already accepted per user — a code can be used only once."""

    __tablename__ = "totp_history"
    __table_args__ = (
        UniqueConstraint("username", "step", name="uq_totp_history_step"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100))
    step: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime, index=True)
