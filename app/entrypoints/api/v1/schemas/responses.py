from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

from app.domain.identity.schemas.identity import ElevationStateSchema
from app.domain.user.schemas.user import PasswordPolicySchema


class StateResponseSchema(BaseModel):
    username: str
    authentication_level: int
    default_redirection_url: str | None = None
    elevated: bool = False


class RedirectResponseSchema(BaseModel):
    """``redirect`` is None when the browser should stay on the portal."""

    redirect: str | None = None


class LogoutResponseSchema(BaseModel):
    safe_target_url: bool


class SafeRedirectionResponseSchema(BaseModel):
    ok: bool


class ConfigurationResponseSchema(BaseModel):
    available_methods: list[str]
    password_change_disabled: bool
    password_reset_disabled: bool
    passkey_login: bool
    remember_me: bool
    theme: str


class PasswordPolicyResponseSchema(PasswordPolicySchema):
    pass


class ElevationStateResponseSchema(ElevationStateSchema):
    pass


class ElevationStartResponseSchema(BaseModel):
    delete_id: str


class ElevationFinishResponseSchema(BaseModel):
    elevated_until: datetime | None


# --- second factor ---------------------------------------------------------------------

from app.domain.duo.schemas.duo import DuoDeviceSchema  # noqa: E402
from app.domain.totp.schemas.totp import TOTPRegistrationSchema  # noqa: E402


class UserInfoResponseSchema(BaseModel):
    display_name: str
    emails: list[str]
    method: str
    has_totp: bool
    has_webauthn: bool
    has_duo: bool


class TOTPConfigurationResponseSchema(BaseModel):
    algorithm: str
    digits: int
    period: int


class TOTPRegistrationResponseSchema(TOTPRegistrationSchema):
    pass


class WebAuthnCredentialResponseSchema(BaseModel):
    id: int
    description: str
    created_at: datetime | None
    last_used_at: datetime | None
    aaguid: str
    attestation_type: str
    transports: list[str]
    backup_eligible: bool
    backup_state: bool


class DuoSignResponseSchema(BaseModel):
    result: str
    redirect: str | None = None
    enroll_url: str | None = None
    devices: list[DuoDeviceSchema] = []


class DuoDevicesResponseSchema(BaseModel):
    result: str
    devices: list[DuoDeviceSchema] = []
    enroll_url: str | None = None
