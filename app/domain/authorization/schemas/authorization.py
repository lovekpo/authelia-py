from __future__ import annotations

from pydantic import BaseModel, ConfigDict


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
