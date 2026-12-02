from __future__ import annotations

from datetime import timedelta

from pydantic import BaseModel, ConfigDict


class SessionCookieSchema(BaseModel):
    """Effective settings for one protected cookie domain (global defaults applied)."""

    model_config = ConfigDict(frozen=True)

    domain: str
    authelia_url: str
    default_redirection_url: str
    name: str
    same_site: str
    expiration: timedelta
    inactivity: timedelta
    remember_me: timedelta
    secure: bool

    @property
    def remember_me_enabled(self) -> bool:
        return self.remember_me > timedelta(0)
