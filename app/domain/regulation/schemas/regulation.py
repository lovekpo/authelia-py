from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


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
