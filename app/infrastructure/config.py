"""Application settings: the single source of truth for every configurable value.

Source priority (first wins)::

    init kwargs > environment > SSM Parameter Store > YAML config file > .env > defaults

Infrastructure values (``MYSQL_URL``, ``REDIS_URL``, ``STORAGE_ENCRYPTION_KEY`` …) are
flat fields, so they can be supplied per environment from env vars or SSM SecureStrings.

Feature configuration (access control rules, session cookies, OIDC clients …) is nested and normally
lives in a YAML file shaped like Authelia's ``configuration.yml`` (not byte-compatible with it). Its
path comes from ``CONFIG_FILE`` (default ``config.yml``). Nested values can still be overridden from
the environment with ``__`` as the delimiter, e.g. ``SESSION__INACTIVITY=10m``.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import timedelta
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    NoDecode,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)
from pydantic_settings.sources.providers.env import parse_env_vars

logger = logging.getLogger(__name__)

CONFIG_FILE_ENV = "CONFIG_FILE"
SSM_PARAMETER_PATH_ENV = "SSM_PARAMETER_PATH"

# --------------------------------------------------------------------------------------
# Durations: accept Authelia-style strings ("1h30m", "5 minutes", "2d"), plain seconds, or ISO-8601.
# --------------------------------------------------------------------------------------

_DURATION_UNITS = {
    "s": 1, "sec": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
    "mo": 2592000, "month": 2592000, "months": 2592000,
    "y": 31536000, "year": 31536000, "years": 31536000,
}  # fmt: skip
_DURATION_PART = re.compile(r"(\d+)\s*([a-z]+)")


def parse_duration(value: Any) -> Any:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return timedelta(seconds=value)
    if not isinstance(value, str):
        return value
    # Authelia uses a capital "M" for months; normalise it before lower-casing.
    text = re.sub(r"(\d)\s*M\b", r"\1mo", value.strip()).lower()
    if text.isdigit():
        return timedelta(seconds=int(text))
    if text.startswith("p"):  # ISO-8601 → let pydantic handle it
        return value
    parts = _DURATION_PART.findall(text)
    if not parts or _DURATION_PART.sub("", text).strip():
        raise ValueError(f"invalid duration {value!r}")
    total = 0
    for amount, unit in parts:
        if unit not in _DURATION_UNITS:
            raise ValueError(f"invalid duration unit {unit!r} in {value!r}")
        total += int(amount) * _DURATION_UNITS[unit]
    return timedelta(seconds=total)


type Duration = Annotated[timedelta, BeforeValidator(parse_duration)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------------------


class AuthzImplementation(StrEnum):
    FORWARD_AUTH = "forward-auth"
    AUTH_REQUEST = "auth-request"
    EXT_AUTHZ = "ext-authz"


class AuthnStrategyName(StrEnum):
    # Authorization → WWW-Authenticate, 401
    HEADER_AUTHORIZATION = "HeaderAuthorization"
    # Proxy-Authorization → Proxy-Authenticate, 407
    HEADER_PROXY_AUTHORIZATION = "HeaderProxyAuthorization"
    # Proxy-Authorization → WWW-Authenticate, 401 (NGINX auth_request only passes 401/403)
    HEADER_AUTH_REQUEST_PROXY_AUTHORIZATION = "HeaderAuthRequestProxyAuthorization"
    COOKIE_SESSION = "CookieSession"


class AuthnStrategyConfig(_Section):
    name: AuthnStrategyName
    # Header strategies only. "bearer" accepts OIDC access tokens granted the
    # `authelia.bearer.authz` scope.
    schemes: list[Literal["basic", "bearer"]] = ["basic"]

    @property
    def is_header(self) -> bool:
        return self.name is not AuthnStrategyName.COOKIE_SESSION


_DEFAULT_AUTHN_STRATEGIES = [
    AuthnStrategyConfig(name=AuthnStrategyName.HEADER_AUTHORIZATION),
    AuthnStrategyConfig(name=AuthnStrategyName.COOKIE_SESSION),
]


class AuthzEndpointConfig(_Section):
    # Tried in order; the first one that authenticates the request wins.
    authn_strategies: list[AuthnStrategyConfig] = Field(
        default_factory=lambda: list(_DEFAULT_AUTHN_STRATEGIES), min_length=1
    )


class RateLimitBucketConfig(_Section):
    period: Duration
    requests: int = Field(gt=0)


class EndpointRateLimitConfig(_Section):
    enable: bool = True
    # IPv6 clients are grouped by this prefix length (one /64 is usually one client).
    ipv6_mask: int = Field(default=64, ge=48, le=128)
    # Empty → the endpoint's defaults (see _DEFAULT_RATE_LIMIT_BUCKETS).
    buckets: list[RateLimitBucketConfig] = []


# (period, requests). Periods of session_elevation_* are multiples of the matching
# identity_validation.elevated_session lifespan (code_lifespan / elevation_lifespan).
_DEFAULT_RATE_LIMIT_BUCKETS: dict[str, list[tuple[float, int]]] = {
    "health": [(60, 60)],
    "reset_password_start": [(600, 5), (900, 10), (1800, 15)],
    "reset_password_finish": [(60, 10), (120, 15)],
    "second_factor_totp": [(60, 30), (120, 40), (600, 50)],
    "second_factor_duo": [(60, 10), (120, 15)],
    "session_elevation_start": [(1, 3), (2, 5), (12, 15)],
    "session_elevation_finish": [(1, 3), (2, 5), (6, 15)],
    "openid_connect_token": [(60, 30), (120, 40), (600, 50), (3600, 100)],
    "openid_connect_userinfo": [(60, 30), (120, 40), (600, 50), (3600, 100)],
    "openid_connect_introspection": [(60, 30), (120, 40), (600, 50), (3600, 100)],
    "openid_connect_revocation": [(60, 30), (120, 40), (600, 50), (3600, 100)],
    "openid_connect_pushed_authorization": [
        (60, 30),
        (120, 40),
        (600, 50),
        (3600, 100),
    ],
}


class RateLimitsConfig(_Section):
    """Per-client-IP request limits for sensitive endpoints (429 + Retry-After)."""

    health: EndpointRateLimitConfig = EndpointRateLimitConfig()
    reset_password_start: EndpointRateLimitConfig = EndpointRateLimitConfig()
    reset_password_finish: EndpointRateLimitConfig = EndpointRateLimitConfig()
    second_factor_totp: EndpointRateLimitConfig = EndpointRateLimitConfig()
    second_factor_duo: EndpointRateLimitConfig = EndpointRateLimitConfig()
    session_elevation_start: EndpointRateLimitConfig = EndpointRateLimitConfig()
    session_elevation_finish: EndpointRateLimitConfig = EndpointRateLimitConfig()
    openid_connect_token: EndpointRateLimitConfig = EndpointRateLimitConfig()
    openid_connect_userinfo: EndpointRateLimitConfig = EndpointRateLimitConfig()
    openid_connect_introspection: EndpointRateLimitConfig = EndpointRateLimitConfig()
    openid_connect_revocation: EndpointRateLimitConfig = EndpointRateLimitConfig()
    openid_connect_pushed_authorization: EndpointRateLimitConfig = (
        EndpointRateLimitConfig()
    )

    def get(self, name: str) -> EndpointRateLimitConfig:
        return getattr(self, name)

    def fill_defaults(self, weights: dict[str, timedelta]) -> None:
        for name, defaults in _DEFAULT_RATE_LIMIT_BUCKETS.items():
            limit = self.get(name)
            if limit.buckets:
                continue
            unit = weights.get(name, timedelta(seconds=1))
            limit.buckets = [
                RateLimitBucketConfig(period=unit * period, requests=requests)
                for period, requests in defaults
            ]


class ServerEndpointsConfig(_Section):
    # Keyed by implementation: forward-auth | auth-request | ext-authz.
    authz: dict[AuthzImplementation, AuthzEndpointConfig] = {}
    rate_limits: RateLimitsConfig = RateLimitsConfig()

    @field_validator("authz")
    @classmethod
    def _validate_authz(
        cls, value: dict[AuthzImplementation, AuthzEndpointConfig]
    ) -> dict[AuthzImplementation, AuthzEndpointConfig]:
        for implementation, endpoint in value.items():
            names = [s.name for s in endpoint.authn_strategies]
            if len(names) != len(set(names)):
                raise ValueError(f"authz {implementation}: duplicate authn strategy")
            if (
                AuthnStrategyName.HEADER_AUTH_REQUEST_PROXY_AUTHORIZATION in names
                and implementation is not AuthzImplementation.AUTH_REQUEST
            ):
                raise ValueError(
                    f"authz {implementation}: HeaderAuthRequestProxyAuthorization is "
                    "only valid for auth-request"
                )
            for strategy in endpoint.authn_strategies:
                if strategy.is_header and not strategy.schemes:
                    raise ValueError(
                        f"authz {implementation}: {strategy.name} needs a scheme"
                    )
        return value

    def authn_strategies(
        self, implementation: AuthzImplementation
    ) -> list[AuthnStrategyConfig]:
        endpoint = self.authz.get(implementation)
        return endpoint.authn_strategies if endpoint else _DEFAULT_AUTHN_STRATEGIES


class ServerConfig(_Section):
    host: str = "0.0.0.0"
    port: int = Field(default=9091, gt=0, lt=65536)
    # Networks whose X-Forwarded-* headers are trusted (the reverse proxies).
    trusted_proxies: list[str] = [
        "127.0.0.1/32",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]
    endpoints: ServerEndpointsConfig = ServerEndpointsConfig()


class LogConfig(_Section):
    level: Literal["debug", "info", "warning", "error"] = "info"
    format: Literal["text", "json"] = "text"
    disable_timestamp: bool = False
    # Write logs to this file instead of stdout. "%d" or "{datetime}" / "{datetime:<strftime>}"
    # is replaced with the process start time (UTC, default "%Y-%m-%dT%H:%M:%SZ").
    # The file is reopened when logrotate moves it away.
    file_path: str = ""
    keep_stdout: bool = False  # also log to stdout when file_path is set


class TOTPConfig(_Section):
    disable: bool = False
    issuer: str = "Authelia"
    algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
    digits: Literal[6, 8] = 6
    period: int = Field(default=30, ge=15)
    skew: int = Field(default=1, ge=0, le=2)
    secret_size: int = Field(default=32, ge=20)


class WebAuthnConfig(_Section):
    disable: bool = False
    enable_passkey_login: bool = False
    display_name: str = "Authelia"
    attestation_conveyance_preference: Literal["none", "indirect", "direct"] = (
        "indirect"
    )
    user_verification: Literal["discouraged", "preferred", "required"] = "preferred"
    timeout: Duration = timedelta(seconds=60)


class DuoConfig(_Section):
    disable: bool = False
    hostname: str = ""
    integration_key: str = ""
    secret_key: SecretStr = SecretStr("")
    enable_self_enrollment: bool = False

    @property
    def enabled(self) -> bool:
        return not self.disable and bool(self.hostname and self.integration_key)


class PasswordHashingConfig(_Section):
    algorithm: Literal["argon2", "bcrypt", "pbkdf2", "scrypt", "sha2crypt"] = "argon2"
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 4
    bcrypt_cost: int = Field(default=12, ge=10, le=31)
    pbkdf2_iterations: int = 310000
    sha2crypt_variant: Literal["sha256", "sha512"] = "sha512"
    sha2crypt_iterations: int = Field(default=50000, ge=1000, le=999999999)


class ExtraAttributeConfig(_Section):
    """A user attribute beyond the standard ones (released as OIDC custom claims)."""

    value_type: Literal["string", "integer", "boolean"] = "string"
    multi_valued: bool = False


# Standard user attribute names; extra attributes must not reuse them.
STANDARD_USER_ATTRIBUTES = frozenset(
    {"username", "display_name", "email", "emails", "groups"}
)
_ATTRIBUTE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def _check_attribute_name(name: str, where: str) -> None:
    if not _ATTRIBUTE_NAME.match(name):
        raise ValueError(f"{where}: invalid attribute name {name!r}")
    if name in STANDARD_USER_ATTRIBUTES:
        raise ValueError(f"{where}: {name!r} is a standard attribute")


class FileBackendConfig(_Section):
    path: Path = Path("users_database.yml")
    password: PasswordHashingConfig = PasswordHashingConfig()
    search_email: bool = False
    search_case_insensitive: bool = False
    # Read from each user's `extra:` map in the users database.
    extra_attributes: dict[str, ExtraAttributeConfig] = {}

    @model_validator(mode="after")
    def _validate_extra(self) -> FileBackendConfig:
        for name in self.extra_attributes:
            _check_attribute_name(name, "authentication_backend.file.extra_attributes")
        return self


class LDAPExtraAttributeConfig(ExtraAttributeConfig):
    name: str = ""  # attribute name exposed to the app (default: the LDAP name)


class LDAPAttributesConfig(_Section):
    username: str = "uid"
    display_name: str = "displayName"
    mail: str = "mail"
    member_of: str = "memberOf"
    group_name: str = "cn"
    distinguished_name: str = "distinguishedName"
    # LDAP attribute -> app attribute (e.g. `departmentNumber: {name: department}`).
    extra: dict[str, LDAPExtraAttributeConfig] = {}

    @model_validator(mode="after")
    def _validate_extra(self) -> LDAPAttributesConfig:
        names = []
        for ldap_name, item in self.extra.items():
            item.name = item.name or ldap_name
            _check_attribute_name(
                item.name, "authentication_backend.ldap.attributes.extra"
            )
            names.append(item.name)
        if len(names) != len(set(names)):
            raise ValueError(
                "authentication_backend.ldap.attributes.extra: duplicate names"
            )
        return self


class LDAPConfig(_Section):
    address: str = "ldap://127.0.0.1:389"
    implementation: Literal[
        "custom", "activedirectory", "freeipa", "lldap", "glauth"
    ] = "custom"
    timeout: Duration = timedelta(seconds=5)
    start_tls: bool = False
    tls_skip_verify: bool = False
    base_dn: str = ""
    additional_users_dn: str = "ou=users"
    users_filter: str = "(&({username_attribute}={input})(objectClass=person))"
    additional_groups_dn: str = "ou=groups"
    groups_filter: str = "(&(member={dn})(objectClass=groupOfNames))"
    user: str = ""
    password: SecretStr = SecretStr("")
    attributes: LDAPAttributesConfig = LDAPAttributesConfig()


class PasswordResetConfig(_Section):
    disable: bool = False
    custom_url: str = ""


class PasswordChangeConfig(_Section):
    disable: bool = False


class AuthenticationBackendConfig(_Section):
    password_reset: PasswordResetConfig = PasswordResetConfig()
    password_change: PasswordChangeConfig = PasswordChangeConfig()
    # How often a session's user details are re-read from the backend (0 = every request).
    refresh_interval: Duration = timedelta(minutes=5)
    file: FileBackendConfig | None = None
    ldap: LDAPConfig | None = None

    @model_validator(mode="after")
    def _exactly_one_backend(self) -> AuthenticationBackendConfig:
        if self.file is not None and self.ldap is not None:
            raise ValueError(
                "authentication_backend: configure either 'file' or 'ldap', not both"
            )
        if self.file is None and self.ldap is None:
            self.file = FileBackendConfig()
        return self


class StandardPasswordPolicy(_Section):
    enabled: bool = False
    min_length: int = Field(default=8, ge=1)
    max_length: int = Field(default=0, ge=0)
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_number: bool = False
    require_special: bool = False


class ZxcvbnPasswordPolicy(_Section):
    enabled: bool = False
    min_score: int = Field(default=3, ge=0, le=4)


class PasswordPolicyConfig(_Section):
    standard: StandardPasswordPolicy = StandardPasswordPolicy()
    zxcvbn: ZxcvbnPasswordPolicy = ZxcvbnPasswordPolicy()

    @model_validator(mode="after")
    def _one_policy(self) -> PasswordPolicyConfig:
        if self.standard.enabled and self.zxcvbn.enabled:
            raise ValueError(
                "password_policy: only one of 'standard' or 'zxcvbn' may be enabled"
            )
        return self


class Policy(StrEnum):
    BYPASS = "bypass"
    ONE_FACTOR = "one_factor"
    TWO_FACTOR = "two_factor"
    DENY = "deny"


def _as_list(value: Any) -> Any:
    if value is None:
        return []
    return [value] if isinstance(value, str) else value


type StrList = Annotated[list[str], BeforeValidator(_as_list)]


def _comma_list(value: Any) -> Any:
    """Env/SSM friendly list: "a,b" or a JSON/YAML list."""
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return _as_list(value)


# NoDecode: pydantic-settings would otherwise insist on JSON for list env values.
type CommaList = Annotated[list[str], NoDecode, BeforeValidator(_comma_list)]


class AccessControlRuleConfig(_Section):
    domain: StrList = []
    domain_regex: StrList = []
    policy: Policy
    # Each entry is an AND-group; entries are OR-ed.
    # e.g. "user:john", "group:admins", "oauth2:client:my-app"
    subject: list[StrList] = []
    networks: StrList = []
    resources: StrList = []
    methods: StrList = []

    @field_validator("subject", mode="before")
    @classmethod
    def _normalise_subject(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [[value]]
        return [[item] if isinstance(item, str) else item for item in value]

    @field_validator("methods")
    @classmethod
    def _upper_methods(cls, value: list[str]) -> list[str]:
        return [m.upper() for m in value]

    @model_validator(mode="after")
    def _requires_domain(self) -> AccessControlRuleConfig:
        if not self.domain and not self.domain_regex:
            raise ValueError("access_control rule requires 'domain' or 'domain_regex'")
        if self.policy is Policy.BYPASS and self.subject:
            raise ValueError(
                "access_control rule with policy 'bypass' cannot have a 'subject'"
            )
        return self


class AccessControlNetworkConfig(_Section):
    name: str
    networks: StrList


class AccessControlConfig(_Section):
    default_policy: Policy = Policy.DENY
    networks: list[AccessControlNetworkConfig] = []
    rules: list[AccessControlRuleConfig] = []


class SessionCookieConfig(_Section):
    domain: str
    authelia_url: str
    default_redirection_url: str = ""
    name: str | None = None
    same_site: Literal["lax", "strict", "none"] | None = None
    expiration: Duration | None = None
    inactivity: Duration | None = None
    remember_me: Duration | None = None

    @field_validator("domain")
    @classmethod
    def _strip_leading_dot(cls, value: str) -> str:
        return value.lower().lstrip(".")


class SessionConfig(_Section):
    name: str = "authelia_session"
    same_site: Literal["lax", "strict", "none"] = "lax"
    expiration: Duration = timedelta(hours=1)
    inactivity: Duration = timedelta(minutes=5)
    # Negative timedelta disables "remember me".
    remember_me: Duration = timedelta(days=30)
    cookies: list[SessionCookieConfig] = []
    key_prefix: str = "authelia"


class RegulationConfig(_Section):
    max_retries: int = Field(default=3, ge=0)  # 0 disables regulation
    find_time: Duration = timedelta(minutes=2)
    ban_time: Duration = timedelta(minutes=5)
    # "user": ban the username; "ip": ban the client IP (stops one IP from walking
    # through many usernames). Both may be enabled.
    modes: list[Literal["user", "ip"]] = Field(default=["user"], min_length=1)

    @field_validator("modes")
    @classmethod
    def _unique_modes(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(value))


class FilesystemNotifierConfig(_Section):
    filename: Path


class SMTPNotifierConfig(_Section):
    # smtp:// (STARTTLS if offered), submission:// (STARTTLS required), smtps:// (TLS)
    address: str = "smtp://127.0.0.1:25"
    timeout: Duration = timedelta(seconds=5)
    username: str = ""
    password: SecretStr = SecretStr("")
    sender: str = "Authelia <admin@example.com>"
    identifier: str = "localhost"
    subject: str = "[Authelia] {title}"
    startup_check_address: str = "test@authelia.com"
    disable_require_tls: bool = False
    tls_skip_verify: bool = False


class NotifierConfig(_Section):
    disable_startup_check: bool = False
    filesystem: FilesystemNotifierConfig | None = None
    smtp: SMTPNotifierConfig | None = None

    @model_validator(mode="after")
    def _one_notifier(self) -> NotifierConfig:
        if self.filesystem is not None and self.smtp is not None:
            raise ValueError(
                "notifier: configure either 'filesystem' or 'smtp', not both"
            )
        if self.filesystem is None and self.smtp is None:
            self.filesystem = FilesystemNotifierConfig(
                filename=Path("notification.txt")
            )
        return self


class ResetPasswordValidationConfig(_Section):
    token_lifespan: Duration = timedelta(minutes=5)


class ElevatedSessionConfig(_Section):
    code_lifespan: Duration = timedelta(minutes=5)
    elevation_lifespan: Duration = timedelta(minutes=10)
    characters: int = Field(default=8, ge=6, le=20)
    require_second_factor: bool = False
    # Users who already completed 2FA in this session are considered elevated without an email code.
    skip_second_factor: bool = False


class IdentityValidationConfig(_Section):
    reset_password: ResetPasswordValidationConfig = ResetPasswordValidationConfig()
    elevated_session: ElevatedSessionConfig = ElevatedSessionConfig()


class OIDCJWKConfig(_Section):
    key_id: str = ""  # default: the key's RFC 7638 thumbprint
    algorithm: Literal["RS256", "ES256"] = "RS256"
    key: SecretStr  # PEM encoded private key
    # False: published in the JWKS but never used to sign — a key being rolled in
    # before it signs, or one rolled out while tokens it signed are still valid.
    signing: bool = True


class OIDCLifespansConfig(_Section):
    access_token: Duration = timedelta(hours=1)
    authorize_code: Duration = timedelta(minutes=1)
    id_token: Duration = timedelta(hours=1)
    refresh_token: Duration = timedelta(minutes=90)


ConsentMode = Literal["auto", "explicit", "implicit", "pre-configured"]
# Scope that lets an access token authenticate forward-auth requests (Bearer scheme).
BEARER_AUTHZ_SCOPE = "authelia.bearer.authz"
GrantType = Literal["authorization_code", "refresh_token", "client_credentials"]
TokenEndpointAuthMethod = Literal[
    "client_secret_basic", "client_secret_post", "private_key_jwt", "none"
]
ResponseMode = Literal["query", "fragment", "form_post"]
ClientAssertionAlgorithm = Literal["RS256", "PS256", "ES256"]
# Scopes with built-in claims (custom scopes cannot reuse these names).
STANDARD_SCOPES = frozenset({"openid", "offline_access", "profile", "email", "groups"})
# Claims the provider sets itself (custom claims cannot override them).
RESERVED_CLAIMS = frozenset(
    {
        "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr",
        "amr", "azp", "at_hash", "c_hash", "sid", "scope", "client_id",
    }
)  # fmt: skip


class OIDCClientPublicKeyConfig(_Section):
    """A client's public key for ``private_key_jwt`` client assertions."""

    key_id: str = ""
    algorithm: ClientAssertionAlgorithm = "RS256"
    key: str  # PEM encoded public key


# Schemes that run code in the browser instead of navigating (the form_post page
# would execute them on the portal's origin).
_FORBIDDEN_REDIRECT_SCHEMES = frozenset(
    {"javascript", "data", "vbscript", "file", "blob"}
)


def _check_redirect_uri(name: str, uri: str) -> None:
    """RFC 6749 §3.1.2: an absolute URI without a fragment. Custom schemes (native
    apps, ``com.example.app:/cb``) are allowed; browser-executable ones are not."""
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if not scheme or any(c.isspace() for c in uri) or "\\" in uri:
        raise ValueError(f"{name}: redirect_uri {uri!r} must be an absolute URI")
    if scheme in _FORBIDDEN_REDIRECT_SCHEMES:
        raise ValueError(f"{name}: redirect_uri scheme {scheme!r} is not allowed")
    if parts.fragment or "#" in uri:
        raise ValueError(f"{name}: redirect_uri {uri!r} must not have a fragment")
    if scheme in ("http", "https") and not parts.hostname:
        raise ValueError(f"{name}: redirect_uri {uri!r} needs a host")


class OIDCClientConfig(_Section):
    client_id: str = Field(min_length=1)
    client_name: str = ""
    # Plain text or a hash from `authelia-py crypto hash` ($argon2id$…, $pbkdf2-sha512$…).
    client_secret: SecretStr = SecretStr("")
    public: bool = False
    authorization_policy: Literal["one_factor", "two_factor"] = "two_factor"
    consent_mode: ConsentMode = "auto"
    pre_configured_consent_duration: Duration | None = None
    redirect_uris: StrList = []
    audience: StrList = []
    scopes: StrList = ["openid", "groups", "profile", "email"]
    grant_types: list[GrantType] = ["authorization_code"]
    response_types: StrList = ["code"]
    token_endpoint_auth_method: TokenEndpointAuthMethod | None = None
    # private_key_jwt: the keys client assertions are signed with, and the allowed alg.
    public_keys: list[OIDCClientPublicKeyConfig] = []
    token_endpoint_auth_signing_alg: ClientAssertionAlgorithm | None = None
    require_pkce: bool = False
    pkce_challenge_method: Literal["", "S256", "plain"] = ""
    response_modes: list[ResponseMode] = ["form_post", "query"]
    require_pushed_authorization_requests: bool = False
    claims_policy: str = ""

    @model_validator(mode="after")
    def _validate(self) -> OIDCClientConfig:
        name = f"oidc client {self.client_id!r}"
        has_secret = bool(self.client_secret.get_secret_value())
        if self.public:
            if has_secret:
                raise ValueError(f"{name}: public clients must not have a secret")
            if self.token_endpoint_auth_method not in (None, "none"):
                raise ValueError(f"{name}: public clients must use 'none' auth")
            self.token_endpoint_auth_method = "none"
        elif self.token_endpoint_auth_method == "private_key_jwt":
            if has_secret:
                raise ValueError(
                    f"{name}: private_key_jwt clients must not have a secret"
                )
            if not self.public_keys:
                raise ValueError(f"{name}: private_key_jwt requires public_keys")
        else:
            if not has_secret:
                raise ValueError(f"{name}: confidential clients require a secret")
            if self.token_endpoint_auth_method in (None, "none"):
                self.token_endpoint_auth_method = "client_secret_basic"
        if self.public_keys and self.token_endpoint_auth_method != "private_key_jwt":
            raise ValueError(f"{name}: public_keys are only used with private_key_jwt")
        if self.token_endpoint_auth_signing_alg and not any(
            k.algorithm == self.token_endpoint_auth_signing_alg
            for k in self.public_keys
        ):
            raise ValueError(
                f"{name}: no public key uses token_endpoint_auth_signing_alg "
                f"{self.token_endpoint_auth_signing_alg}"
            )
        if not self.response_modes:
            raise ValueError(f"{name}: response_modes must not be empty")
        if "client_credentials" in self.grant_types and self.public:
            raise ValueError(
                f"oidc client {self.client_id!r}: client_credentials needs a confidential client"
            )
        if "authorization_code" in self.grant_types and not self.redirect_uris:
            raise ValueError(
                f"oidc client {self.client_id!r}: redirect_uris is required"
            )
        for uri in self.redirect_uris:
            _check_redirect_uri(name, uri)
        if self.consent_mode == "auto":
            self.consent_mode = (
                "pre-configured" if self.pre_configured_consent_duration else "explicit"
            )
        if (
            self.consent_mode == "pre-configured"
            and self.pre_configured_consent_duration is None
        ):
            self.pre_configured_consent_duration = timedelta(days=7)
        if BEARER_AUTHZ_SCOPE in self.scopes:
            self._validate_bearer_authz()
        return self

    def _validate_bearer_authz(self) -> None:
        """Tokens that open protected sites get the strictest client requirements."""
        name = f"oidc client {self.client_id!r} ({BEARER_AUTHZ_SCOPE})"
        if not self.audience:
            raise ValueError(f"{name}: audience is required")
        if "authorization_code" in self.grant_types:
            if not self.require_pkce or self.pkce_challenge_method != "S256":
                raise ValueError(
                    f"{name}: require_pkce: true and pkce_challenge_method: S256 "
                    "are required"
                )
            if self.consent_mode != "explicit":
                raise ValueError(f"{name}: consent_mode must be explicit")
            if not self.require_pushed_authorization_requests:
                raise ValueError(
                    f"{name}: require_pushed_authorization_requests: true is required"
                )


class OIDCPushedAuthorizationsConfig(_Section):
    # Require PAR for every client (per client: require_pushed_authorization_requests).
    enforce: bool = False
    # How long a pushed request_uri stays usable (it must outlive login + 2FA + consent).
    context_lifespan: Duration = timedelta(minutes=5)


class OIDCCustomClaimConfig(_Section):
    attribute: (
        str  # user attribute (standard or an extra attribute) the value comes from
    )


class OIDCClaimsPolicyConfig(_Section):
    # Claims of granted custom scopes to put in the ID token too (always in userinfo).
    id_token: StrList = []
    # Claim name -> user attribute (default: the attribute named like the claim).
    custom_claims: dict[str, OIDCCustomClaimConfig] = {}


class OIDCScopeConfig(_Section):
    claims: StrList = []
    description: str = ""  # shown on the consent page


class OIDCConfig(_Section):
    issuer_private_keys: list[OIDCJWKConfig] = Field(default=[], alias="jwks")
    lifespans: OIDCLifespansConfig = OIDCLifespansConfig()
    enforce_pkce: Literal["public_clients_only", "always", "never"] = (
        "public_clients_only"
    )
    enable_pkce_plain_challenge: bool = False
    cors_allowed_origins: StrList = []
    pushed_authorizations: OIDCPushedAuthorizationsConfig = (
        OIDCPushedAuthorizationsConfig()
    )
    claims_policies: dict[str, OIDCClaimsPolicyConfig] = {}
    scopes: dict[str, OIDCScopeConfig] = {}
    clients: list[OIDCClientConfig] = []

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _validate(self) -> OIDCConfig:
        where = "identity_providers.oidc"
        ids = [c.client_id for c in self.clients]
        if len(ids) != len(set(ids)):
            raise ValueError(f"{where}: client_id values must be unique")
        key_ids = [k.key_id for k in self.issuer_private_keys if k.key_id]
        if len(key_ids) != len(set(key_ids)):
            raise ValueError(f"{where}.jwks: key_id values must be unique")
        if self.issuer_private_keys and not any(
            k.signing and k.algorithm == "RS256" for k in self.issuer_private_keys
        ):
            raise ValueError(f"{where}.jwks: needs an RS256 key with signing: true")
        for scope, definition in self.scopes.items():
            if scope in STANDARD_SCOPES or scope == BEARER_AUTHZ_SCOPE:
                raise ValueError(f"{where}.scopes: {scope!r} is a built-in scope")
            for claim in definition.claims:
                if claim in RESERVED_CLAIMS:
                    raise ValueError(f"{where}.scopes.{scope}: {claim!r} is reserved")
        for policy_name, policy in self.claims_policies.items():
            for claim in policy.custom_claims:
                if claim in RESERVED_CLAIMS:
                    raise ValueError(
                        f"{where}.claims_policies.{policy_name}: {claim!r} is reserved"
                    )
        for client in self.clients:
            if (
                client.claims_policy
                and client.claims_policy not in self.claims_policies
            ):
                raise ValueError(
                    f"oidc client {client.client_id!r}: unknown claims_policy "
                    f"{client.claims_policy!r}"
                )
        return self


class IdentityProvidersConfig(_Section):
    oidc: OIDCConfig | None = None


# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    app_env: Literal["development", "test", "production"] = "development"
    debug: bool = False
    ssm_parameter_path: str = ""
    sentry_dsn: str = ""

    # --- infrastructure (flat: env / SSM friendly) ---
    mysql_url: str = "mysql+aiomysql://authelia:authelia@localhost:3306/authelia"
    sqlalchemy_echo: bool = False
    db_pool_size: int = Field(default=10, gt=0)
    db_max_overflow: int = Field(default=20, ge=0)
    # "memory://" uses an in-process fake (requires the `memory` extra) — dev only.
    # rediss:// enables TLS. With Sentinel the URL still supplies credentials, the
    # database index and the scheme; its host/port are replaced by the elected master.
    redis_url: str = "redis://localhost:6379/0"
    redis_max_connections: int = Field(default=100, gt=0)
    redis_connect_timeout: float = Field(default=2.0, gt=0)
    redis_socket_timeout: float = Field(default=3.0, gt=0)
    # High availability: "host:port,host:port" of the Sentinel nodes + the master name.
    redis_sentinel_nodes: CommaList = []
    redis_sentinel_master: str = ""
    redis_sentinel_username: str = ""
    redis_sentinel_password: SecretStr = SecretStr("")
    # TLS (rediss://). Also used for the Sentinel nodes when Sentinel is enabled.
    redis_tls_ca_file: str = ""
    redis_tls_cert_file: str = ""  # client certificate (mTLS)
    redis_tls_key_file: str = ""
    redis_tls_skip_verify: bool = False
    redis_tls_min_version: Literal["TLS1.2", "TLS1.3"] = "TLS1.2"
    # Encrypts TOTP secrets at rest. At least 20 characters; required in production.
    storage_encryption_key: SecretStr = SecretStr("")
    # Signs OIDC opaque tokens (HMAC). At least 32 characters when OIDC is enabled.
    oidc_hmac_secret: SecretStr = SecretStr("")
    theme: Literal["light", "dark", "auto"] = "auto"
    default_2fa_method: Literal["", "totp", "webauthn", "mobile_push"] = ""

    server: ServerConfig = ServerConfig()
    log: LogConfig = LogConfig()
    totp: TOTPConfig = TOTPConfig()
    webauthn: WebAuthnConfig = WebAuthnConfig()
    duo_api: DuoConfig = DuoConfig()
    authentication_backend: AuthenticationBackendConfig = AuthenticationBackendConfig()
    password_policy: PasswordPolicyConfig = PasswordPolicyConfig()
    access_control: AccessControlConfig = AccessControlConfig()
    session: SessionConfig = SessionConfig()
    regulation: RegulationConfig = RegulationConfig()
    notifier: NotifierConfig = NotifierConfig()
    identity_validation: IdentityValidationConfig = IdentityValidationConfig()
    identity_providers: IdentityProvidersConfig = IdentityProvidersConfig()

    @model_validator(mode="after")
    def _validate_cross_fields(self) -> Settings:
        elevated = self.identity_validation.elevated_session
        self.server.endpoints.rate_limits.fill_defaults(
            {
                "session_elevation_start": elevated.code_lifespan,
                "session_elevation_finish": elevated.elevation_lifespan,
            }
        )
        named = {n.name for n in self.access_control.networks}
        for rule in self.access_control.rules:
            for net in rule.networks:
                if net not in named:
                    try:
                        ipaddress.ip_network(net, strict=False)
                    except ValueError as exc:
                        raise ValueError(
                            f"access_control: unknown network {net!r}"
                        ) from exc
        key = self.storage_encryption_key.get_secret_value()
        if key and len(key) < 20:
            raise ValueError("storage_encryption_key must be at least 20 characters")
        hmac_secret = self.oidc_hmac_secret.get_secret_value()
        if self.oidc is not None and hmac_secret and len(hmac_secret) < 32:
            raise ValueError("oidc_hmac_secret must be at least 32 characters")
        if self.app_env == "production":
            missing = []
            if not key:
                missing.append("STORAGE_ENCRYPTION_KEY")
            if self.oidc is not None and not hmac_secret:
                missing.append("OIDC_HMAC_SECRET")
            if self.oidc is not None and not self.oidc.issuer_private_keys:
                missing.append("identity_providers.oidc.jwks")
            if not self.session.cookies:
                missing.append("session.cookies")
            if missing:
                raise ValueError("required in production: " + ", ".join(missing))
        for cookie in self.session.cookies:
            if (
                not cookie.authelia_url.startswith("https://")
                and self.app_env == "production"
            ):
                raise ValueError(
                    f"session.cookies[{cookie.domain}].authelia_url must use https"
                )
        self._validate_redis()
        return self

    def _validate_redis(self) -> None:
        scheme = self.redis_url.split("://", 1)[0].lower()
        if scheme not in ("redis", "rediss", "unix", "memory"):
            raise ValueError(
                "redis_url must use redis://, rediss://, unix:// or memory://"
            )
        if scheme == "memory" and self.app_env == "production":
            raise ValueError("redis_url memory:// is for local development only")
        if bool(self.redis_sentinel_nodes) != bool(self.redis_sentinel_master):
            raise ValueError(
                "redis_sentinel_nodes and redis_sentinel_master must be set together"
            )
        if self.redis_sentinel_nodes and scheme not in ("redis", "rediss"):
            raise ValueError("redis sentinel needs a redis:// or rediss:// redis_url")
        for node in self.redis_sentinel_nodes:
            host, sep, port = node.rpartition(":")
            if not sep or not host or not port.isdigit():
                raise ValueError(
                    f"redis_sentinel_nodes: expected host:port, got {node!r}"
                )
        tls_options = (
            self.redis_tls_ca_file,
            self.redis_tls_cert_file,
            self.redis_tls_key_file,
            self.redis_tls_skip_verify,
        )
        if any(tls_options) and scheme != "rediss":
            raise ValueError("redis_tls_* options require a rediss:// redis_url")
        if bool(self.redis_tls_cert_file) != bool(self.redis_tls_key_file):
            raise ValueError("redis_tls_cert_file and redis_tls_key_file go together")
        if self.redis_tls_skip_verify and self.app_env == "production":
            # Replayed by log_config_sources() once logging is configured.
            _ssm_log_records.append(
                (
                    logging.WARNING,
                    "[config] redis_tls_skip_verify disables certificate checks",
                )
            )

    # ---- helpers

    @property
    def oidc(self) -> OIDCConfig | None:
        return self.identity_providers.oidc

    @property
    def available_second_factor_methods(self) -> list[str]:
        methods = []
        if not self.totp.disable:
            methods.append("totp")
        if not self.webauthn.disable:
            methods.append("webauthn")
        if self.duo_api.enabled:
            methods.append("mobile_push")
        return methods

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        env_file = getattr(dotenv_settings, "env_file", None)
        sources = (
            init_settings,
            env_settings,
            SsmParameterStoreSource(settings_cls, env_file=env_file),
            YamlConfigSettingsSource(settings_cls, yaml_file=config_file_path()),
            dotenv_settings,
            file_secret_settings,
        )
        _capture_field_sources(settings_cls, sources)
        return sources


def config_file_path() -> Path:
    return Path(os.environ.get(CONFIG_FILE_ENV, "config.yml"))


# --------------------------------------------------------------------------------------
# SSM Parameter Store source (optional; silently skipped without boto3 / a configured path)
# --------------------------------------------------------------------------------------

_ssm_log_records: list[tuple[int, str]] = []


@lru_cache(maxsize=8)
def _load_ssm_parameters(path: str) -> tuple[tuple[str, str], ...]:
    try:
        import boto3
    except ImportError:
        _ssm_log_records.append(
            (logging.WARNING, "[config] boto3 not installed; SSM source skipped")
        )
        return ()
    try:
        paginator = boto3.client("ssm").get_paginator("get_parameters_by_path")
        collected: dict[str, str] = {}
        for page in paginator.paginate(Path=path, Recursive=True, WithDecryption=True):
            for param in page.get("Parameters", []):
                collected[param["Name"].rsplit("/", 1)[-1]] = param["Value"]
    except (
        Exception
    ) as exc:  # credentials/permissions → fall back to the file / defaults
        _ssm_log_records.append((logging.WARNING, f"[config] SSM lookup failed: {exc}"))
        return ()
    _ssm_log_records.append(
        (logging.INFO, f"[config] loaded {len(collected)} SSM parameters from {path}")
    )
    return tuple(collected.items())


class SsmParameterStoreSource(EnvSettingsSource):
    def __init__(self, settings_cls: type[BaseSettings], env_file: Any = None) -> None:
        self._ssm_env_file = env_file
        super().__init__(settings_cls)

    def _resolve_ssm_path(self) -> str:
        if value := os.environ.get(SSM_PARAMETER_PATH_ENV, "").strip():
            return value
        env_file = self._ssm_env_file
        if not env_file:
            return ""
        candidates = env_file if isinstance(env_file, list | tuple) else [env_file]
        for candidate in candidates:
            values = dotenv_values(candidate, encoding="utf-8")
            if value := (values.get(SSM_PARAMETER_PATH_ENV) or "").strip():
                return value
        return ""

    def _load_env_vars(self) -> Any:
        path = self._resolve_ssm_path()
        if not path:
            return {}
        return parse_env_vars(
            dict(_load_ssm_parameters(path)),
            self.case_sensitive,
            self.env_ignore_empty,
            self.env_parse_none_str,
        )


# --------------------------------------------------------------------------------------
# Per-field source logging (captured at import, replayed once logging is configured)
# --------------------------------------------------------------------------------------

_field_sources: dict[str, str] = {}
_config_sources_logged = False


def _capture_field_sources(
    settings_cls: type[BaseSettings], sources: tuple[PydanticBaseSettingsSource, ...]
) -> None:
    _field_sources.clear()
    provided: list[tuple[str, set[str]]] = []
    for source in sources:
        try:
            keys = set(source().keys())
        except Exception:
            keys = set()
        provided.append((type(source).__name__, keys))
    for field in settings_cls.model_fields:
        _field_sources[field] = next(
            (name for name, keys in provided if field in keys), "default"
        )


def log_config_sources() -> None:
    global _config_sources_logged
    if _config_sources_logged:
        return
    _config_sources_logged = True
    for level, msg in _ssm_log_records:
        logger.log(level, msg)
    logger.info(
        "[config] file: %s (exists=%s)",
        config_file_path(),
        config_file_path().is_file(),
    )
    for field, source in _field_sources.items():
        if source != "default":
            logger.info("[config] %s ← %s", field, source)


settings = Settings()
