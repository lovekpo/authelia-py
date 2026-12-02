"""YAML users database (Authelia's ``users_database.yml``)::

    users:
      john:
        disabled: false
        displayname: John Doe
        password: "$argon2id$v=19$m=65536,t=3,p=4$..."
        email: john@example.com        # or `emails: [a@x, b@x]`
        groups: [admins, dev]
        extra:                         # only keys listed in `extra_attributes`
          department: R&D

The file is re-read whenever its mtime changes and rewritten atomically on password
changes. Disk IO runs in a worker thread so the event loop never blocks.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from app.domain.user.repositories.attributes import coerce_extra_attributes
from app.domain.user.repositories.user_backend import UserBackendError
from app.domain.user.schemas.user import UserDetailsSchema
from app.domain.user.services.password_hashing import (
    UnsupportedHashError,
    hash_password,
    verify_password,
)
from app.infrastructure.config import FileBackendConfig


class _FileUser(BaseModel):
    disabled: bool = False
    displayname: str = ""
    password: str
    email: str | None = None
    emails: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("groups", "emails", mode="before")
    @classmethod
    def _as_list(cls, value: Any) -> Any:
        if value is None:
            return []
        return [value] if isinstance(value, str) else value

    def all_emails(self) -> list[str]:
        return ([self.email] if self.email else []) + [
            e for e in self.emails if e != self.email
        ]


class _FileDatabase(BaseModel):
    users: dict[str, _FileUser] = Field(default_factory=dict)


class FileUserRepository:
    # Shared across repository instances (one per request) for the same file.
    _lock = threading.Lock()
    _cache: dict[Path, tuple[float, _FileDatabase]] = {}

    def __init__(self, config: FileBackendConfig) -> None:
        self._config = config
        self._path = config.path

    # ---- loading -------------------------------------------------------------------

    def _load_sync(self) -> _FileDatabase:
        try:
            mtime = self._path.stat().st_mtime
        except FileNotFoundError as exc:
            raise UserBackendError(f"users database {self._path} not found") from exc
        cached = self._cache.get(self._path)
        if cached and cached[0] == mtime:
            return cached[1]
        try:
            raw = yaml.safe_load(self._path.read_text(encoding="utf-8")) or {}
            database = _FileDatabase.model_validate(raw)
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            raise UserBackendError(
                f"users database {self._path} is invalid: {exc}"
            ) from exc
        self._cache[self._path] = (mtime, database)
        return database

    def _find_sync(self, identifier: str) -> tuple[str, _FileUser] | None:
        database = self._load_sync()
        if identifier in database.users:
            return identifier, database.users[identifier]
        needle = identifier.casefold()
        if self._config.search_case_insensitive:
            for name, user in database.users.items():
                if name.casefold() == needle:
                    return name, user
        if self._config.search_email and "@" in identifier:
            for name, user in database.users.items():
                if needle in (e.casefold() for e in user.all_emails()):
                    return name, user
        return None

    # ---- UserBackend -------------------------------------------------------------------

    def _check_password_sync(self, username: str, password: str) -> bool:
        found = self._find_sync(username)
        if found is None or found[1].disabled:
            return False
        try:
            return verify_password(password, found[1].password)
        except UnsupportedHashError as exc:
            raise UserBackendError(f"user {found[0]!r}: {exc}") from exc

    async def check_password(self, username: str, password: str) -> bool:
        return await asyncio.to_thread(self._check_password_sync, username, password)

    def _details_sync(self, username: str) -> UserDetailsSchema | None:
        found = self._find_sync(username)
        if found is None or found[1].disabled:
            return None
        name, user = found
        return UserDetailsSchema(
            username=name,
            display_name=user.displayname or name,
            emails=user.all_emails(),
            groups=user.groups,
            extra=coerce_extra_attributes(
                name, user.extra, self._config.extra_attributes
            ),
        )

    async def get_details(self, username: str) -> UserDetailsSchema | None:
        return await asyncio.to_thread(self._details_sync, username)

    def _update_password_sync(self, username: str, new_password: str) -> None:
        with self._lock:
            try:
                raw = yaml.safe_load(self._path.read_text(encoding="utf-8")) or {}
            except (OSError, yaml.YAMLError) as exc:
                raise UserBackendError(f"cannot read {self._path}: {exc}") from exc
            users = raw.get("users") or {}
            if username not in users:
                raise UserBackendError(f"user {username!r} not found")
            users[username]["password"] = hash_password(
                new_password, self._config.password
            )
            # Atomic replace so a crash never leaves a half-written database.
            fd, tmp = tempfile.mkstemp(
                dir=self._path.parent, prefix=".users-", suffix=".yml"
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    yaml.safe_dump(raw, handle, sort_keys=False, allow_unicode=True)
                if self._path.exists():
                    os.chmod(tmp, self._path.stat().st_mode & 0o777)
                os.replace(tmp, self._path)
            except OSError as exc:
                Path(tmp).unlink(missing_ok=True)
                raise UserBackendError(f"cannot write {self._path}: {exc}") from exc
            self._cache.pop(self._path, None)

    async def update_password(self, username: str, new_password: str) -> None:
        await asyncio.to_thread(self._update_password_sync, username, new_password)

    async def ping(self) -> None:
        await asyncio.to_thread(self._load_sync)
