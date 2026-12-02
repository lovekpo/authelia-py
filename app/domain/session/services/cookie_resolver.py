from __future__ import annotations

from urllib.parse import urlsplit

from app.domain.session.schemas.cookie import SessionCookieSchema
from app.infrastructure.config import SessionConfig


class CookieResolver:
    """Maps a host name to the session cookie domain that protects it."""

    def __init__(self, config: SessionConfig) -> None:
        self._cookies = [
            SessionCookieSchema(
                domain=c.domain,
                authelia_url=c.authelia_url.rstrip("/"),
                default_redirection_url=c.default_redirection_url,
                name=c.name or config.name,
                same_site=c.same_site or config.same_site,
                expiration=c.expiration or config.expiration,
                inactivity=c.inactivity
                if c.inactivity is not None
                else config.inactivity,
                remember_me=c.remember_me
                if c.remember_me is not None
                else config.remember_me,
                secure=c.authelia_url.startswith("https://"),
            )
            for c in config.cookies
        ]
        # Most specific domain first so "a.b.example.com" beats "example.com".
        self._cookies.sort(key=lambda c: len(c.domain), reverse=True)

    @property
    def cookies(self) -> list[SessionCookieSchema]:
        return list(self._cookies)

    def for_host(self, host: str) -> SessionCookieSchema | None:
        host = host.lower().split(":", 1)[0].rstrip(".")
        for cookie in self._cookies:
            if host == cookie.domain or host.endswith("." + cookie.domain):
                return cookie
        return None

    def for_url(self, url: str) -> SessionCookieSchema | None:
        parts = urlsplit(url)
        if not parts.hostname:
            return None
        return self.for_host(parts.hostname)

    def is_safe_redirection(self, url: str, *, allow_http: bool = False) -> bool:
        """True when ``url`` is an absolute URL on a protected domain (open-redirect guard)."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme != "https" and not (allow_http and parts.scheme == "http"):
            return False
        if parts.username or parts.password or not parts.hostname:
            return False
        return self.for_host(parts.hostname) is not None
