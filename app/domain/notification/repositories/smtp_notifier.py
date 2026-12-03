"""SMTP notifier (aiosmtplib).

``address`` schemes: ``smtp://`` (STARTTLS when offered; required unless
``disable_require_tls``), ``submission://`` (STARTTLS required) and ``smtps://`` (TLS).
"""

from __future__ import annotations

import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from urllib.parse import urlsplit

import aiosmtplib

from app.domain.notification.schemas.notification import EmailMessageSchema
from app.infrastructure.config import SMTPNotifierConfig
from app.infrastructure.exceptions import ExternalServiceError
from app.infrastructure.i18n import N_


class NotifierError(ExternalServiceError):
    default_message = N_("Unable to send the email.")


class SMTPNotifier:
    def __init__(self, config: SMTPNotifierConfig) -> None:
        self._config = config
        parts = urlsplit(config.address)
        self._scheme = parts.scheme or "smtp"
        self._host = parts.hostname or "localhost"
        default_port = {"smtps": 465, "submission": 587}.get(self._scheme, 25)
        self._port = parts.port or default_port

    def _client(self) -> aiosmtplib.SMTP:
        context = ssl.create_default_context()
        if self._config.tls_skip_verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        implicit_tls = self._scheme == "smtps"
        require_starttls = self._scheme == "submission" or (
            self._scheme == "smtp" and not self._config.disable_require_tls
        )
        return aiosmtplib.SMTP(
            hostname=self._host,
            port=self._port,
            use_tls=implicit_tls,
            start_tls=None if implicit_tls else (True if require_starttls else None),
            tls_context=context,
            timeout=self._config.timeout.total_seconds(),
            local_hostname=self._config.identifier,
        )

    async def _deliver(self, message: EmailMessage | None) -> None:
        client = self._client()
        try:
            async with client:
                if self._config.username:
                    await client.login(
                        self._config.username, self._config.password.get_secret_value()
                    )
                if message is not None:
                    await client.send_message(message)
                else:
                    await client.noop()
        except (aiosmtplib.SMTPException, OSError) as exc:
            raise NotifierError(f"smtp delivery failed: {exc}") from exc

    async def send(self, message: EmailMessageSchema) -> None:
        email = EmailMessage()
        email["From"] = self._config.sender
        email["To"] = formataddr((message.recipient_name, message.recipient))
        email["Subject"] = self._config.subject.format(title=message.subject)
        email["Message-ID"] = make_msgid(domain=self._config.identifier)
        email.set_content(message.text_body)
        email.add_alternative(message.html_body, subtype="html")
        await self._deliver(email)

    async def check(self) -> None:
        await self._deliver(None)
