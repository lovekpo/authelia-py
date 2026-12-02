from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database import Base, BigIntPK


class OAuth2Token(Base):
    """Authorization codes, access tokens and refresh tokens (``kind``).

    Only the HMAC digest of the bearer value is stored (``signature``). All tokens
    issued from one authorization share a ``grant_id`` so they can be revoked together.
    """

    __tablename__ = "oauth2_tokens"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    signature: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    grant_id: Mapped[str] = mapped_column(String(36), index=True)
    client_id: Mapped[str] = mapped_column(String(255), index=True)
    username: Mapped[str] = mapped_column(String(100), default="")
    subject: Mapped[str] = mapped_column(String(255), default="")
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    audience: Mapped[list[str]] = mapped_column(JSON, default=list)
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    issued_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)


class OAuth2ConsentSession(Base):
    """A pending/answered consent request, keyed by a random challenge id."""

    __tablename__ = "oauth2_consent_sessions"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    challenge_id: Mapped[str] = mapped_column(String(36), unique=True)
    client_id: Mapped[str] = mapped_column(String(255))
    username: Mapped[str] = mapped_column(String(100), index=True)
    requested_scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    requested_audience: Mapped[list[str]] = mapped_column(JSON, default=list)
    granted_scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    granted_audience: Mapped[list[str]] = mapped_column(JSON, default=list)
    # The original authorization request parameters (to resume after consent).
    form_data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    responded_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)
    granted: Mapped[bool | None] = mapped_column(Boolean, default=None)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, default=None)


class OAuth2ConsentPreconfiguration(Base):
    """A remembered consent ("pre-configured" consent mode)."""

    __tablename__ = "oauth2_consent_preconfigurations"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), index=True)
    client_id: Mapped[str] = mapped_column(String(255))
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    audience: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class UserOpaqueIdentifier(Base):
    """Stable opaque ``sub`` claim per user (never the username itself)."""

    __tablename__ = "user_opaque_identifiers"
    __table_args__ = (UniqueConstraint("sector", "username"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    sector: Mapped[str] = mapped_column(String(255), default="")
    username: Mapped[str] = mapped_column(String(100))
    identifier: Mapped[str] = mapped_column(String(36), unique=True)
