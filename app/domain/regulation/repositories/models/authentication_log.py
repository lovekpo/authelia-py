from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database import Base, BigIntPK


class AuthenticationLog(Base):
    __tablename__ = "authentication_logs"
    __table_args__ = (
        Index("ix_authentication_logs_username_time", "username", "time"),
        Index("ix_authentication_logs_remote_ip_time", "remote_ip", "time"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    time: Mapped[datetime] = mapped_column(DateTime, index=True)
    successful: Mapped[bool] = mapped_column(Boolean)
    banned: Mapped[bool] = mapped_column(Boolean, default=False)
    username: Mapped[str] = mapped_column(String(100))
    # "password", "totp", "webauthn", "duo", "basic"
    auth_type: Mapped[str] = mapped_column(String(32))
    remote_ip: Mapped[str | None] = mapped_column(String(64), default=None)
    request_uri: Mapped[str | None] = mapped_column(String(1024), default=None)
    request_method: Mapped[str | None] = mapped_column(String(10), default=None)
