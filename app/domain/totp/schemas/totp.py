from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class TOTPConfigurationSchema(BaseModel):
    """A user's TOTP configuration. ``secret`` stays encrypted outside the service."""

    model_config = ConfigDict(from_attributes=True)

    username: str
    issuer: str
    algorithm: str
    digits: int
    period: int
    secret: bytes
    created_at: datetime | None = None
    last_used_at: datetime | None = None


class TOTPRegistrationSchema(BaseModel):
    """What the user needs to configure an authenticator app."""

    secret: str
    otpauth_url: str
    qr_svg: str
    algorithm: str
    digits: int
    period: int


class SecondFactorInventorySchema(BaseModel):
    """Which second factors a user has configured, and the one to offer first."""

    method: str
    has_totp: bool
    has_webauthn: bool
    has_duo: bool

    @property
    def configured(self) -> list[str]:
        return [
            m
            for m, ok in (
                ("totp", self.has_totp),
                ("webauthn", self.has_webauthn),
                ("mobile_push", self.has_duo),
            )
            if ok
        ]


class TOTPExportSchema(BaseModel):
    """A decrypted TOTP configuration (``storage user totp export``)."""

    username: str
    issuer: str
    algorithm: str
    digits: int
    period: int
    secret: str  # base32, plaintext
    uri: str  # otpauth:// — re-enrolls an authenticator app
    created_at: datetime | None = None
    last_used_at: datetime | None = None
