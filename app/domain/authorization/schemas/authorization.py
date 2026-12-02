from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.infrastructure.config import Policy

# "requires_login": the rule depends on who the user is, and the subject is anonymous.
type RuleMatch = Literal["match", "no_match", "requires_login"]


class AccessTargetSchema(BaseModel):
    """The request being authorized (as reported by the reverse proxy)."""

    model_config = ConfigDict(frozen=True)

    scheme: str
    domain: str
    path: str  # path + "?query" when present
    method: str
    remote_ip: str | None = None

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.domain}{self.path}"


class SubjectSchema(BaseModel):
    """Who is asking: a user (possibly anonymous) or an OAuth2 client."""

    model_config = ConfigDict(frozen=True)

    username: str = ""
    groups: list[str] = []
    client_id: str = ""

    @property
    def is_anonymous(self) -> bool:
        return not self.username and not self.client_id


class RuleEvaluationSchema(BaseModel):
    """How one rule fared against a request. ``None`` = criterion not configured."""

    index: int
    policy: Policy
    domain: bool
    resources: bool | None
    methods: bool | None
    networks: bool | None
    subject: RuleMatch | None
    result: RuleMatch


class PolicyExplanationSchema(BaseModel):
    """Every rule's evaluation and the decision (``access-control check-policy``)."""

    rules: list[RuleEvaluationSchema]
    decisive_rule: int | None  # None = no rule matched, the default policy applies
    policy: Policy
