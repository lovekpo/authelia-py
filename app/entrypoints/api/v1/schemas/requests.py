from __future__ import annotations

from pydantic import BaseModel, Field


class FirstFactorRequestSchema(BaseModel):
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=1024)
    keep_me_logged_in: bool = False
    target_url: str | None = Field(default=None, max_length=4096)
    request_method: str | None = Field(default=None, max_length=10)


class LogoutRequestSchema(BaseModel):
    target_url: str | None = Field(default=None, max_length=4096)


class SafeRedirectionRequestSchema(BaseModel):
    uri: str = Field(max_length=4096)


class ResetPasswordStartRequestSchema(BaseModel):
    username: str = Field(min_length=1, max_length=256)


class ResetPasswordFinishRequestSchema(BaseModel):
    token: str = Field(min_length=1, max_length=512)
    password: str = Field(min_length=1, max_length=1024)


class ResetPasswordRevokeRequestSchema(BaseModel):
    token: str = Field(min_length=1, max_length=512)


class ChangePasswordRequestSchema(BaseModel):
    old_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class ElevationFinishRequestSchema(BaseModel):
    code: str = Field(min_length=4, max_length=64)


# --- second factor ---------------------------------------------------------------------


class PreferredMethodRequestSchema(BaseModel):
    method: str = Field(min_length=1, max_length=32)


class TOTPSignRequestSchema(BaseModel):
    token: str = Field(min_length=6, max_length=10)
    target_url: str | None = Field(default=None, max_length=4096)


class TOTPRegisterFinishRequestSchema(BaseModel):
    token: str = Field(min_length=6, max_length=10)


class WebAuthnSignRequestSchema(BaseModel):
    credential: dict
    target_url: str | None = Field(default=None, max_length=4096)


class WebAuthnRegisterStartRequestSchema(BaseModel):
    description: str = Field(min_length=1, max_length=64)


class WebAuthnRegisterFinishRequestSchema(BaseModel):
    credential: dict


class WebAuthnCredentialUpdateRequestSchema(BaseModel):
    description: str = Field(min_length=1, max_length=64)


class PasskeySignRequestSchema(BaseModel):
    credential: dict
    keep_me_logged_in: bool = False
    target_url: str | None = Field(default=None, max_length=4096)


class DuoSignRequestSchema(BaseModel):
    target_url: str | None = Field(default=None, max_length=4096)


class DuoDeviceRequestSchema(BaseModel):
    device: str = Field(min_length=1, max_length=64)
    method: str = Field(min_length=1, max_length=16)
