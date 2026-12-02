"""Development notifier: appends every message to a text file instead of sending it."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from app.domain.notification.schemas.notification import EmailMessageSchema


class FilesystemNotifier:
    def __init__(self, filename: Path) -> None:
        self._filename = filename

    def _write(self, message: EmailMessageSchema) -> None:
        self._filename.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).isoformat()
        block = (
            f"Date: {stamp}\nRecipient: {message.recipient_name} <{message.recipient}>\n"
            f"Subject: {message.subject}\n\n{message.text_body}\n\n" + "=" * 72 + "\n"
        )
        with self._filename.open("a", encoding="utf-8") as handle:
            handle.write(block)

    async def send(self, message: EmailMessageSchema) -> None:
        await asyncio.to_thread(self._write, message)

    async def check(self) -> None:
        await asyncio.to_thread(
            self._filename.parent.mkdir, parents=True, exist_ok=True
        )
