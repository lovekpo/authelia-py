"""Portal and email localisation (gettext catalogs read with Babel).

Message ids are the English strings; ``app/locales/<locale>/LC_MESSAGES/messages.po``
holds the translations and is read directly at startup (no compiled ``.mo`` files to
keep in sync). English needs no catalog.

The locale of the current request lives in a context variable set by
``LocaleMiddleware``: the language the user picked in the portal footer (cookie
``LANGUAGE_COOKIE``), else ``Accept-Language``. Everything rendered while handling the
request — pages, JSON error details, emails (also those delivered by a background task,
which copies the context) — uses it. Outside a request (CLI) it is ``DEFAULT_LOCALE``.

Placeholders use ``%(name)s`` like Jinja's i18n extension, so translators see one style.
Mark strings that are translated later (class attributes, constants) with ``N_``.
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import timedelta
from functools import cache
from gettext import NullTranslations
from pathlib import Path

from babel import Locale
from babel.dates import format_timedelta
from babel.messages.extract import extract_from_file
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po
from babel.support import Translations
from starlette.requests import cookie_parser
from starlette.types import ASGIApp, Receive, Scope, Send

LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
PORTAL_JS = Path(__file__).resolve().parent.parent / "static" / "portal.js"
DEFAULT_LOCALE = "en"
SUPPORTED_LOCALES: tuple[str, ...] = (
    DEFAULT_LOCALE,
    *sorted(
        p.name
        for p in LOCALES_DIR.iterdir()
        if (p / "LC_MESSAGES" / "messages.po").is_file()
    ),
)

# Host-only preference cookie. A sibling subdomain could set one for the parent domain;
# the worst it can do is pick another supported language.
LANGUAGE_COOKIE = "authelia_lang"
LANGUAGE_COOKIE_MAX_AGE = 365 * 24 * 3600

_locale: ContextVar[str] = ContextVar("locale", default=DEFAULT_LOCALE)


def N_(message: str) -> str:  # noqa: N802 - the gettext convention
    """Mark ``message`` for extraction; it is translated where it is displayed."""
    return message


@cache
def translations(locale: str) -> NullTranslations:
    if locale == DEFAULT_LOCALE:
        return NullTranslations()
    with (LOCALES_DIR / locale / "LC_MESSAGES" / "messages.po").open("rb") as po:
        catalog = read_po(po, locale=locale)
    buffer = io.BytesIO()
    write_mo(buffer, catalog)  # fuzzy entries are skipped: they fall back to English
    buffer.seek(0)
    return Translations(buffer)


def negotiate(accept_language: str | None) -> str:
    """The best supported locale for an ``Accept-Language`` header (RFC 9110 q-values)."""
    ranked: list[tuple[float, int, str]] = []
    for index, item in enumerate((accept_language or "").split(",")):
        tag, _, params = item.strip().partition(";")
        quality = 1.0
        for param in params.split(";"):
            name, _, value = param.strip().partition("=")
            if name == "q":
                try:
                    quality = float(value)
                except ValueError:
                    quality = 0.0
        if tag and quality > 0:
            ranked.append((-quality, index, tag.strip().lower().replace("_", "-")))
    for _quality, _index, tag in sorted(ranked):
        language = tag.split("-", 1)[0]
        if language in SUPPORTED_LOCALES:
            return language
    return DEFAULT_LOCALE


def language_names() -> list[tuple[str, str]]:
    """(locale, its name in that language) for the language switcher."""
    return [
        (code, Locale.parse(code).get_display_name(code).capitalize())
        for code in SUPPORTED_LOCALES
    ]


def get_locale() -> str:
    return _locale.get()


@contextmanager
def use_locale(locale: str) -> Iterator[None]:
    token = _locale.set(locale if locale in SUPPORTED_LOCALES else DEFAULT_LOCALE)
    try:
        yield
    finally:
        _locale.reset(token)


def gettext(message: str, **params: object) -> str:
    text = translations(get_locale()).gettext(message)
    return text % params if params else text


def ngettext(singular: str, plural: str, n: int, **params: object) -> str:
    text = translations(get_locale()).ngettext(singular, plural, n)
    return text % {"num": n, **params}


def format_lifespan(delta: timedelta) -> str:
    """ "5 minutes" / "5분": whole hours as hours, anything else in minutes."""
    minutes = max(1, int(delta.total_seconds() // 60))
    unit = "hour" if minutes >= 60 and minutes % 60 == 0 else "minute"
    return format_timedelta(
        timedelta(minutes=minutes),
        granularity=unit,
        threshold=10**9,  # never round up to a larger unit
        locale=get_locale(),
    )


@cache
def _js_message_ids() -> tuple[str, ...]:
    found = extract_from_file("javascript", PORTAL_JS, keywords={"t": None})
    return tuple(dict.fromkeys(message for _, message, _, _ in found))


def js_messages() -> dict[str, str]:
    """Translations of the strings ``portal.js`` shows (``t("…")``), for the page."""
    if get_locale() == DEFAULT_LOCALE:
        return {}
    return {message: gettext(message) for message in _js_message_ids()}


class LocaleMiddleware:
    """Picks the request's locale: preference cookie, then ``Accept-Language``."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        cookies: dict[str, str] = {}
        accept_language = ""
        for name, value in scope["headers"]:
            if name == b"cookie":  # HTTP/2 may split cookies over several headers
                cookies.update(cookie_parser(value.decode("latin-1")))
            elif name == b"accept-language":
                accept_language = value.decode("latin-1")
        chosen = cookies.get(LANGUAGE_COOKIE)
        if chosen not in SUPPORTED_LOCALES:
            chosen = negotiate(accept_language)
        with use_locale(chosen):
            await self.app(scope, receive, send)
