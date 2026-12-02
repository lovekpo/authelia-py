from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.clock import utcnow
from app.infrastructure.database import Base, BigIntPK


class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    __table_args__ = (
        UniqueConstraint("rp_id", "username", "description", name="uq_webauthn_desc"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), index=True)
    rp_id: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(String(64))
    # base64url credential id
    credential_id: Mapped[str] = mapped_column(String(512), unique=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    aaguid: Mapped[str] = mapped_column(String(36), default="")
    attestation_type: Mapped[str] = mapped_column(String(32), default="none")
    transports: Mapped[str] = mapped_column(String(128), default="")
    backup_eligible: Mapped[bool] = mapped_column(Boolean, default=False)
    backup_state: Mapped[bool] = mapped_column(Boolean, default=False)
    discoverable: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, server_default=func.now()
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)


class WebAuthnUser(Base):
    """Stable opaque WebAuthn user handle per (rp_id, username) — passkey lookup."""

    __tablename__ = "webauthn_users"
    __table_args__ = (UniqueConstraint("rp_id", "username", name="uq_webauthn_user"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    rp_id: Mapped[str] = mapped_column(String(255))
    username: Mapped[str] = mapped_column(String(100))
    # base64url of 64 random bytes
    user_handle: Mapped[str] = mapped_column(String(128), unique=True)
