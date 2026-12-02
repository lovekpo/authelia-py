"""Forward-auth decision: policy (from the rules) × authentication level (from the session)."""

from __future__ import annotations

from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel

from app.domain.authorization.schemas.authorization import (
    AccessTargetSchema,
    SubjectSchema,
)
from app.domain.authorization.services.authorizer import Authorizer
from app.domain.session.schemas.session import AuthenticationLevel
from app.infrastructure.config import Policy


class AuthzOutcome(StrEnum):
    ALLOWED = "allowed"
    # Not (sufficiently) authenticated: send the user to the portal.
    UNAUTHORIZED = "unauthorized"
    # Authenticated but the rules deny access.
    FORBIDDEN = "forbidden"


class AuthzIdentitySchema(BaseModel):
    username: str = ""
    # Set instead of username for OAuth2 client_credentials bearer tokens.
    client_id: str = ""
    display_name: str = ""
    emails: list[str] = []
    groups: list[str] = []
    level: AuthenticationLevel = AuthenticationLevel.NOT_AUTHENTICATED


class AuthzDecisionSchema(BaseModel):
    outcome: AuthzOutcome
    policy: Policy
    identity: AuthzIdentitySchema


_REQUIRED_LEVEL = {
    Policy.ONE_FACTOR: AuthenticationLevel.ONE_FACTOR,
    Policy.TWO_FACTOR: AuthenticationLevel.TWO_FACTOR,
}


class AuthzService:
    def __init__(self, authorizer: Authorizer) -> None:
        self._authorizer = authorizer

    def decide(
        self, target: AccessTargetSchema, identity: AuthzIdentitySchema
    ) -> AuthzDecisionSchema:
        subject = SubjectSchema(
            username=identity.username if identity.level else "",
            groups=identity.groups if identity.level else [],
            client_id=identity.client_id if identity.level else "",
        )
        policy = self._authorizer.policy_for(target, subject)
        authenticated = identity.level > AuthenticationLevel.NOT_AUTHENTICATED
        match policy:
            case Policy.BYPASS:
                outcome = AuthzOutcome.ALLOWED
            case Policy.DENY:
                outcome = (
                    AuthzOutcome.FORBIDDEN
                    if authenticated
                    else AuthzOutcome.UNAUTHORIZED
                )
            case _:
                ok = identity.level >= _REQUIRED_LEVEL[policy]
                outcome = AuthzOutcome.ALLOWED if ok else AuthzOutcome.UNAUTHORIZED
        return AuthzDecisionSchema(outcome=outcome, policy=policy, identity=identity)

    def required_policy(
        self, target: AccessTargetSchema, subject: SubjectSchema
    ) -> Policy:
        return self._authorizer.policy_for(target, subject)

    def requires_second_factor(
        self,
        target_url: str | None,
        method: str | None,
        username: str,
        groups: list[str],
        remote_ip: str | None,
        second_factor_available: bool,
    ) -> bool:
        """Whether a user who just completed 1FA must still do 2FA for ``target_url``.

        Without a target the portal offers the second factor whenever one exists.
        """
        if not second_factor_available:
            return False
        if not target_url:
            return True
        parts = urlsplit(target_url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        target = AccessTargetSchema(
            scheme=parts.scheme,
            domain=parts.hostname or "",
            path=path,
            method=(method or "GET").upper(),
            remote_ip=remote_ip,
        )
        subject = SubjectSchema(username=username, groups=groups)
        return self._authorizer.policy_for(target, subject) is Policy.TWO_FACTOR
