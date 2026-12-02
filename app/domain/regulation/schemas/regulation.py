from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

type BanKind = Literal["user", "ip"]


class AuthenticationAttemptSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    time: datetime
    successful: bool
    username: str
    auth_type: str
    remote_ip: str | None = None
    request_uri: str | None = None
    request_method: str | None = None


class RequestContextSchema(BaseModel):
    """Where an authentication attempt came from (for the audit trail)."""

    remote_ip: str | None = None
    request_uri: str | None = None
    request_method: str | None = None


class ManualBanSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: BanKind
    subject: str
    reason: str
    created_at: datetime
    expires_at: datetime | None  # None = until revoked
    revoked_at: datetime | None = None


class BanSchema(BaseModel):
    """An active ban, automatic (``regulation``) or placed by hand (``manual``)."""

    kind: BanKind
    subject: str
    source: Literal["regulation", "manual"]
    until: datetime | None  # None = until revoked
    reason: str = ""
