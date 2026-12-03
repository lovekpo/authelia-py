from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class RememberedAccountSchema(BaseModel):
    """One account this browser signed in with (account chooser list entry).

    ``session_id`` is empty once the account signed out on this browser; the entry
    stays so the user can pick it again (with a password) until they remove it.
    """

    model_config = ConfigDict(frozen=True)

    username: str
    display_name: str = ""
    session_id: str = ""


class AccountChoiceSchema(BaseModel):
    """An account as the chooser shows it."""

    model_config = ConfigDict(frozen=True)

    username: str
    display_name: str
    signed_in: bool
    current: bool = False
