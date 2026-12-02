from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TokenKind(StrEnum):
    CODE = "code"
    ACCESS = "access"
    REFRESH = "refresh"
    # A pushed authorization request (RFC 9126); ``extra["params"]`` holds the request.
    PUSHED_REQUEST = "par"
    # A seen client assertion ``jti`` (private_key_jwt replay protection).
    CLIENT_ASSERTION = "assertion"


class TokenRecordSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    signature: str
    kind: TokenKind
    grant_id: str
    client_id: str
    username: str = ""
    subject: str = ""
    scopes: list[str] = []
    audience: list[str] = []
    extra: dict[str, Any] = {}
    issued_at: datetime
    expires_at: datetime
    used_at: datetime | None = None
    revoked_at: datetime | None = None

    def active(self, now: datetime) -> bool:
        return (
            self.used_at is None and self.revoked_at is None and self.expires_at > now
        )


class ConsentSessionSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    challenge_id: str
    client_id: str
    username: str
    requested_scopes: list[str] = []
    requested_audience: list[str] = []
    granted_scopes: list[str] = []
    granted_audience: list[str] = []
    form_data: dict[str, Any] = {}
    created_at: datetime
    expires_at: datetime
    responded_at: datetime | None = None
    granted: bool | None = None
    used_at: datetime | None = None


class ConsentPreconfigurationSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    username: str
    client_id: str
    scopes: list[str] = []
    audience: list[str] = []
    created_at: datetime
    expires_at: datetime
    revoked: bool = False


class AuthorizationRequestSchema(BaseModel):
    """A validated authorization request."""

    client_id: str
    redirect_uri: str
    response_type: str
    response_mode: str = "query"
    scopes: list[str]
    audience: list[str] = []
    state: str | None = None
    nonce: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None
    prompt: list[str] = []
    max_age: int | None = None
    auth_after: int | None = None
    consent_id: str | None = None
    # Raw parameters (without consent_id) used to resume the request after login/consent.
    # For a pushed request only client_id + request_uri (the rest stays server side).
    params: dict[str, str] = Field(default_factory=dict)
    # Digest of the pushed request_uri, consumed when the code is issued.
    pushed_request: str | None = None

    @property
    def is_openid(self) -> bool:
        return "openid" in self.scopes


class AuthenticatedUserSchema(BaseModel):
    """What the provider needs to know about the portal session."""

    username: str
    level: int
    auth_time: datetime | None
    first_factor_at: datetime | None
    amr: list[str] = []


class AuthorizeOutcomeKind(StrEnum):
    LOGIN = "login"  # send the user to the portal
    CONSENT = "consent"  # show the consent page
    REDIRECT = "redirect"  # back to the client (code)


class AuthorizationResponseSchema(BaseModel):
    """Parameters for the client's redirect_uri, delivered per ``response_mode``."""

    redirect_uri: str
    params: dict[str, str] = {}
    mode: str = "query"  # "query" | "fragment" | "form_post"


class AuthorizeOutcomeSchema(BaseModel):
    kind: AuthorizeOutcomeKind
    # LOGIN: the authorize URL to come back to.
    url: str = ""
    # REDIRECT: the response for the client (code, or an error).
    response: AuthorizationResponseSchema | None = None
    # LOGIN: the current session must be dropped first (prompt=login / max_age).
    force_reauthentication: bool = False
    consent_id: str = ""


class ConsentViewSchema(BaseModel):
    challenge_id: str
    client_id: str
    client_name: str
    scopes: list[str]
    audience: list[str]
    can_remember: bool
    remember_for_seconds: int = 0


class PushedRequestSchema(BaseModel):
    request_uri: str
    expires_in: int


class IssuedTokensSchema(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str
    refresh_token: str | None = None
    id_token: str | None = None


class IntrospectionSchema(BaseModel):
    active: bool
    scope: str | None = None
    client_id: str | None = None
    sub: str | None = None
    username: str | None = None
    exp: int | None = None
    iat: int | None = None
    aud: list[str] | None = None
    token_type: str | None = None
