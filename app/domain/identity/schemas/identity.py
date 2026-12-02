from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class IdentityVerificationSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    public_id: str
    username: str
    action: str
    issued_at: datetime
    expires_at: datetime
    consumed_at: datetime | None = None
    revoked_at: datetime | None = None

    def usable(self, now: datetime) -> bool:
        return (
            self.consumed_at is None
            and self.revoked_at is None
            and self.expires_at > now
        )


class OneTimeCodeSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    public_id: str
    code_digest: str
    username: str
    intent: str
    issued_at: datetime
    expires_at: datetime
    attempts: int
    consumed_at: datetime | None = None
    revoked_at: datetime | None = None

    def usable(self, now: datetime) -> bool:
        return (
            self.consumed_at is None
            and self.revoked_at is None
            and self.expires_at > now
        )


class ElevationStateSchema(BaseModel):
    """What the portal needs to know before a sensitive operation."""

    elevated: bool
    expires_at: datetime | None = None
    # Elevation is not needed at all (e.g. skip_second_factor and 2FA done).
    skip: bool = False
    # A second factor must be completed before elevating.
    require_second_factor: bool = False
    can_skip_second_factor: bool = False
