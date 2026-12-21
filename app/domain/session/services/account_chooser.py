"""Account chooser: the accounts this browser signed in with, and switching between them.

Every account keeps its own server-side session; the browser holds the active one in
the session cookie and the rest in an encrypted, portal-host-only list cookie. Picking
an account only re-activates a session that is still alive (domain, inactivity, user
refresh and 2FA rules all apply as usual), so switching never lowers the
authentication bar. A dead session means "sign in again" with the username filled in.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging

from app.domain.session.schemas.account import (
    AccountChoiceSchema,
    RememberedAccountSchema,
)
from app.domain.session.schemas.session import AuthenticationLevel, UserSessionSchema
from app.domain.session.services.session_service import SessionService
from app.domain.user.services.user_service import UserService
from app.infrastructure.crypto import (
    DecryptionError,
    b64url,
    decrypt_with,
    encrypt_with,
    storage_secret,
)

logger = logging.getLogger(__name__)

MAX_ACCOUNTS = 10
_MAX_NAME = 256
_MAX_DISPLAY_NAME = 64
_MAX_SESSION_ID = 128


# Cookies written before the v1 format no longer decrypt: the list starts empty once.
_AAD = b"__Host-authelia_accounts"


def _secret() -> str:
    # Purpose-bound so the list cookie never decrypts as (or with) stored data.
    return "account-chooser:" + storage_secret()


def encode_accounts(accounts: list[RememberedAccountSchema]) -> str:
    rows = [[a.username, a.display_name, a.session_id] for a in accounts]
    plaintext = json.dumps(rows, separators=(",", ":")).encode()
    return b64url(encrypt_with(_secret(), plaintext, aad=_AAD))


def decode_accounts(value: str | None) -> list[RememberedAccountSchema]:
    """The list in ``value``; empty when missing, tampered or from another key."""
    if not value:
        return []
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        plaintext = decrypt_with(_secret(), raw, aad=_AAD)
        rows = json.loads(plaintext)
    except DecryptionError, binascii.Error, ValueError, UnicodeError:
        logger.info("discarding unreadable account chooser cookie")
        return []
    if not isinstance(rows, list):
        return []
    accounts: list[RememberedAccountSchema] = []
    for row in rows[:MAX_ACCOUNTS]:
        if (
            isinstance(row, list)
            and len(row) == 3
            and all(isinstance(v, str) for v in row)
            and row[0]
        ):
            accounts.append(
                RememberedAccountSchema(
                    username=row[0][:_MAX_NAME],
                    display_name=row[1][:_MAX_DISPLAY_NAME],
                    session_id=row[2][:_MAX_SESSION_ID],
                )
            )
    return accounts


def find_account(
    accounts: list[RememberedAccountSchema], username: str
) -> RememberedAccountSchema | None:
    return next((a for a in accounts if a.username == username), None)


def remember(
    accounts: list[RememberedAccountSchema], session: UserSessionSchema
) -> list[RememberedAccountSchema]:
    """``session``'s account moved to the front with its current session id."""
    entry = RememberedAccountSchema(
        username=session.username,
        display_name=(session.display_name or "")[:_MAX_DISPLAY_NAME],
        session_id=session.session_id,
    )
    rest = [a for a in accounts if a.username != session.username]
    return [entry, *rest][:MAX_ACCOUNTS]


def mark_signed_out(
    accounts: list[RememberedAccountSchema], *usernames: str
) -> list[RememberedAccountSchema]:
    return [
        a.model_copy(update={"session_id": ""}) if a.username in usernames else a
        for a in accounts
    ]


def forget(
    accounts: list[RememberedAccountSchema], username: str
) -> list[RememberedAccountSchema]:
    return [a for a in accounts if a.username != username]


class AccountChooserService:
    def __init__(self, sessions: SessionService, users: UserService) -> None:
        self._sessions = sessions
        self._users = users

    async def _live(self, account: RememberedAccountSchema) -> UserSessionSchema | None:
        """The account's session if it is still signed in as that very user."""
        if not account.session_id:
            return None
        session = await self._sessions.load(account.session_id)
        if (
            session is None
            or session.username != account.username
            or session.level < AuthenticationLevel.ONE_FACTOR
        ):
            return None
        return session

    async def choices(
        self,
        accounts: list[RememberedAccountSchema],
        current: UserSessionSchema,
    ) -> list[AccountChoiceSchema]:
        result = []
        for account in accounts:
            session = await self._live(account)
            result.append(
                AccountChoiceSchema(
                    username=account.username,
                    display_name=(session.display_name if session else "")
                    or account.display_name
                    or account.username,
                    signed_in=session is not None,
                    current=session is not None
                    and session.session_id == current.session_id,
                )
            )
        return result

    async def switch(
        self, accounts: list[RememberedAccountSchema], username: str
    ) -> UserSessionSchema | None:
        """The re-activated session for ``username``; None means sign in again."""
        account = find_account(accounts, username)
        if account is None:
            return None
        session = await self._live(account)
        if session is None:
            return None
        refreshed = await self._sessions.refresh_user_if_due(session, self._users)
        if refreshed is None:
            return None
        await self._sessions.touch(refreshed)
        logger.info("account chooser: switched to %s", username)
        return refreshed

    async def sign_out(
        self, accounts: list[RememberedAccountSchema], *usernames: str
    ) -> None:
        """Destroy the listed sessions of ``usernames`` (all accounts when empty)."""
        for account in accounts:
            if usernames and account.username not in usernames:
                continue
            session = await self._live(account)
            if session is not None:
                await self._sessions.destroy(session)
