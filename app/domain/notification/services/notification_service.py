"""Renders notification templates (Jinja2) and hands them to the configured notifier."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Protocol

from jinja2 import Environment

from app.domain.notification.schemas.notification import EmailMessageSchema
from app.domain.user.schemas.user import UserDetailsSchema
from app.infrastructure.clock import utcnow

logger = logging.getLogger(__name__)


class Notifier(Protocol):
    async def send(self, message: EmailMessageSchema) -> None: ...

    async def check(self) -> None: ...


def _human(delta: timedelta) -> str:
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours = minutes // 60
    return f"{hours} hour{'s' if hours != 1 else ''}"


class NotificationService:
    def __init__(self, notifier: Notifier, templates: Environment) -> None:
        self._notifier = notifier
        self._templates = templates

    def _render(self, name: str, context: dict[str, Any]) -> tuple[str, str]:
        text = self._templates.get_template(f"email/{name}.txt").render(**context)
        html = self._templates.get_template(f"email/{name}.html").render(**context)
        return text, html

    async def _send(
        self, user: UserDetailsSchema, title: str, name: str, **ctx: Any
    ) -> None:
        if not user.email:
            logger.warning(
                "user %s has no email address; notification skipped", user.username
            )
            return
        context = {
            "title": title,
            "display_name": user.display_name or user.username,
            **ctx,
        }
        text, html = self._render(name, context)
        await self._notifier.send(
            EmailMessageSchema(
                recipient=user.email,
                recipient_name=user.display_name,
                subject=title,
                text_body=text,
                html_body=html,
            )
        )

    async def send_password_reset_link(
        self,
        user: UserDetailsSchema,
        link: str,
        revoke_link: str,
        lifespan: timedelta,
        remote_ip: str | None,
    ) -> None:
        await self._send(
            user,
            "Reset your password",
            "identity_verification_link",
            link=link,
            revoke_link=revoke_link,
            lifespan=_human(lifespan),
            remote_ip=remote_ip or "unknown",
        )

    async def send_one_time_code(
        self,
        user: UserDetailsSchema,
        code: str,
        revoke_link: str,
        lifespan: timedelta,
        remote_ip: str | None,
    ) -> None:
        await self._send(
            user,
            "Confirm your identity",
            "identity_verification_otc",
            code=code,
            revoke_link=revoke_link,
            lifespan=_human(lifespan),
            remote_ip=remote_ip or "unknown",
        )

    async def send_event(
        self, user: UserDetailsSchema, event: str, details: dict[str, str] | None = None
    ) -> None:
        """Security event notice (password changed, 2FA device added/removed …).

        Best effort: a failed notice never fails the operation it describes.
        """
        try:
            await self._send(
                user,
                event,
                "event",
                event=event,
                details=details or {},
                when=utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            )
        except Exception:
            logger.warning("failed to send event notification %r", event, exc_info=True)

    async def check(self) -> None:
        await self._notifier.check()
