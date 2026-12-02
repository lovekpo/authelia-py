from __future__ import annotations

from datetime import datetime
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AuthenticationLevel(IntEnum):
    NOT_AUTHENTICATED = 0
    ONE_FACTOR = 1
    TWO_FACTOR = 2


class UserSessionSchema(BaseModel):
    """Server-side session state, stored as JSON in Redis under an opaque id.

    Anonymous sessions exist too (e.g. a passkey login challenge before 1FA).
    ``pending`` holds short-lived, method-specific state (WebAuthn challenge, TOTP
    secret awaiting confirmation …) keyed by purpose.
    """

    model_config = ConfigDict(validate_assignment=True)

    session_id: str
    cookie_domain: str
    created_at: datetime
    last_activity_at: datetime

    username: str = ""
    display_name: str = ""
    emails: list[str] = []
    groups: list[str] = []
    level: AuthenticationLevel = AuthenticationLevel.NOT_AUTHENTICATED
    # Authentication methods references (RFC 8176): "pwd", "otp", "hwk", "mfa", ...
    amr: list[str] = []
    first_factor_at: datetime | None = None
    second_factor_at: datetime | None = None
    keep_me_logged_in: bool = False
    refreshed_at: datetime | None = None
    elevated_until: datetime | None = None
    pending: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_anonymous(self) -> bool:
        return not self.username or self.level == AuthenticationLevel.NOT_AUTHENTICATED

    @property
    def email(self) -> str:
        return self.emails[0] if self.emails else ""

    @property
    def auth_time(self) -> datetime | None:
        return self.second_factor_at or self.first_factor_at
