"""Portal / email localisation: locale negotiation, catalog completeness, rendering."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest
from babel.messages.extract import extract_from_dir
from babel.messages.frontend import parse_mapping_cfg
from babel.messages.pofile import read_po
from httpx import AsyncClient, Response

from app.domain.user.services.password_policy import PasswordPolicyError
from app.infrastructure.i18n import (
    LANGUAGE_COOKIE,
    LOCALES_DIR,
    SUPPORTED_LOCALES,
    format_lifespan,
    gettext,
    js_messages,
    negotiate,
    use_locale,
)
from app.infrastructure.templating import template_env
from tests.conftest import login, read_notifications

ROOT = Path(__file__).resolve().parent.parent
KO = {"Accept-Language": "ko-KR,ko;q=0.9,en;q=0.8"}
_PLACEHOLDER = re.compile(r"%\((\w+)\)[sd]")


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, "en"),
        ("", "en"),
        ("ko", "ko"),
        ("ko-KR,ko;q=0.9", "ko"),
        ("en-US,en;q=0.9,ko;q=0.8", "en"),
        ("fr-FR,ko;q=0.5", "ko"),  # first supported language by preference
        ("fr, en;q=0.1, ko;q=0.2", "ko"),  # q-values win over order
        ("ko;q=0, en", "en"),  # q=0 means "not acceptable"
        ("ko;q=abc, de", "en"),
        ("de-DE", "en"),
        ("KO_kr", "ko"),
    ],
)
def test_negotiate(header: str | None, expected: str) -> None:
    assert negotiate(header) == expected


# --- catalogs --------------------------------------------------------------------------


def _extracted() -> set[str | tuple[str, ...]]:
    with (ROOT / "babel.cfg").open() as cfg:
        method_map, options_map = parse_mapping_cfg(cfg)
    found = extract_from_dir(
        ROOT / "app",
        method_map,
        options_map,
        keywords={
            "_": None,
            "gettext": None,
            "ngettext": (1, 2),
            "N_": None,
            "t": None,
        },
    )
    return {message for _, _, message, _, _ in found}


@pytest.mark.parametrize("locale", [loc for loc in SUPPORTED_LOCALES if loc != "en"])
def test_catalog_is_complete(locale: str) -> None:
    """Every string in the code has a translation, with the same placeholders."""
    with (LOCALES_DIR / locale / "LC_MESSAGES" / "messages.po").open("rb") as po:
        catalog = read_po(po, locale=locale)
    entries = {m.id: m for m in catalog if m.id}
    extracted = _extracted()
    missing = sorted(map(str, extracted - entries.keys()))
    assert not missing, f"run pybabel extract/update and translate: {missing}"
    stale = sorted(map(str, entries.keys() - extracted))
    assert not stale, f"no longer used, run pybabel update: {stale}"
    for message_id, message in entries.items():
        assert message.string and all(message.string), message_id
        assert "fuzzy" not in message.flags, message_id
        ids = message_id if isinstance(message_id, tuple) else (message_id,)
        strings = (
            message.string if isinstance(message.string, tuple) else (message.string,)
        )
        expected = {p for i in ids for p in _PLACEHOLDER.findall(i)}
        for translated in strings:
            assert set(_PLACEHOLDER.findall(translated)) == expected, message_id


def test_lifespans() -> None:
    assert format_lifespan(timedelta(minutes=5)) == "5 minutes"
    assert format_lifespan(timedelta(minutes=1)) == "1 minute"
    assert format_lifespan(timedelta(minutes=90)) == "90 minutes"  # never rounded up
    assert format_lifespan(timedelta(hours=2)) == "2 hours"
    with use_locale("ko"):
        assert format_lifespan(timedelta(minutes=5)) == "5분"
        assert format_lifespan(timedelta(hours=2)) == "2시간"


def test_unknown_locale_falls_back_to_english() -> None:
    with use_locale("xx"):
        assert gettext("Sign in") == "Sign in"


def test_translated_markup_escapes_parameters() -> None:
    template = template_env.from_string('{{ _("Hi %(name)s,", name=name) }}')
    with use_locale("ko"):
        html = template.render(name="<script>x</script>")
    assert "&lt;script&gt;" in html
    assert "<script>" not in html


def test_password_policy_problems_are_translated_one_by_one() -> None:
    error = PasswordPolicyError(
        problems=[
            ("Password must be at least %(count)s characters.", {"count": 12}),
            ("Password must contain a number.", {}),
        ]
    )
    assert str(error) == (
        "Password must be at least 12 characters. Password must contain a number."
    )
    with use_locale("ko"):
        assert error.localized() == (
            "비밀번호는 12자 이상이어야 합니다. 비밀번호에 숫자가 있어야 합니다."
        )


def test_js_messages_only_for_translated_locales() -> None:
    assert js_messages() == {}
    with use_locale("ko"):
        messages = js_messages()
    assert messages["Authenticated."] == "인증되었습니다."
    assert messages["Remove %(name)s?"] == "%(name)s을(를) 삭제할까요?"


# --- requests --------------------------------------------------------------------------


async def test_portal_defaults_to_english(client: AsyncClient) -> None:
    resp = await client.get("/")
    assert '<html lang="en"' in resp.text
    assert "Username" in resp.text
    assert resp.headers["content-language"] == "en"
    assert resp.headers["vary"] == "Accept-Language, Cookie"


async def test_portal_in_korean(client: AsyncClient) -> None:
    resp = await client.get("/", headers=KO)
    assert '<html lang="ko"' in resp.text
    assert "사용자 이름" in resp.text
    assert "<title>로그인 - Authelia</title>" in resp.text
    assert resp.headers["content-language"] == "ko"


async def test_api_errors_follow_the_request_locale(client: AsyncClient) -> None:
    body = {"username": "john", "password": "wrong"}
    english = await client.post("/api/v1/firstfactor", json=body)
    korean = await client.post("/api/v1/firstfactor", json=body, headers=KO)
    assert english.json()["detail"] == "Authentication failed. Check your credentials."
    assert korean.json()["detail"] == "인증에 실패했습니다. 입력한 정보를 확인하세요."


async def test_pages_embed_translations_for_portal_js(client: AsyncClient) -> None:
    await login(client)
    english = await client.get("/settings")
    korean = await client.get("/settings", headers=KO)
    assert '<script type="application/json" id="i18n-messages">{}</script>' in (
        english.text
    )
    block = re.search(r'id="i18n-messages">(.*?)</script>', korean.text)
    assert block
    assert json.loads(block.group(1))["Identity verified."] == "본인 확인을 마쳤습니다."
    assert "보안 설정" in korean.text


async def test_email_uses_the_requesters_locale(client: AsyncClient) -> None:
    await login(client)
    resp = await client.post("/api/v1/user/session/elevation", headers=KO)
    assert resp.status_code == 200
    mail = read_notifications()
    assert "본인 확인" in mail  # subject + title
    assert "분 후에 만료됩니다" in mail
    assert "John Doe님, 안녕하세요." in mail


# --- language switcher -----------------------------------------------------------------


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)


async def _switch(client: AsyncClient, lang: str, rd: str) -> Response:
    page = await client.get("/")
    return await client.post(
        "/language", data={"csrf_token": _csrf(page.text), "lang": lang, "rd": rd}
    )


async def test_footer_offers_every_language(client: AsyncClient) -> None:
    html = (await client.get("/reset-password/start", headers=KO)).text
    assert 'name="rd" value="/reset-password/start"' in html
    assert 'value="en" lang="en" class="link">English</button>' in html
    assert (
        'value="ko" lang="ko" class="link" aria-current="true" disabled>한국어' in html
    )


async def test_chosen_language_beats_accept_language(client: AsyncClient) -> None:
    resp = await _switch(client, "ko", "/settings?x=1")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/settings?x=1"
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith(f"{LANGUAGE_COOKIE}=ko;")
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()
    assert "domain=" not in cookie.lower()  # host-only

    page = await client.get("/", headers={"Accept-Language": "en"})
    assert '<html lang="ko"' in page.text
    assert page.headers["vary"] == "Accept-Language, Cookie"
    # The choice also applies to the JSON API (and so to emails sent by it).
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "john", "password": "wrong"}
    )
    assert resp.json()["detail"] == "인증에 실패했습니다. 입력한 정보를 확인하세요."

    await _switch(client, "en", "/")
    assert '<html lang="en"' in (await client.get("/", headers=KO)).text


async def test_unknown_language_is_ignored(client: AsyncClient) -> None:
    resp = await _switch(client, "xx", "/")
    assert resp.status_code == 303
    assert "set-cookie" not in resp.headers
    client.cookies.set(LANGUAGE_COOKIE, "xx")
    assert '<html lang="ko"' in (await client.get("/", headers=KO)).text


@pytest.mark.parametrize(
    "rd",
    ["//evil.com/", "/\\evil.com", "https://evil.com/", "evil", "/\t/evil.com", ""],
)
async def test_switcher_only_returns_to_local_paths(
    client: AsyncClient, rd: str
) -> None:
    resp = await _switch(client, "ko", rd)
    assert resp.headers["location"] == "/"


async def test_switcher_requires_csrf(client: AsyncClient) -> None:
    resp = await client.post("/language", data={"lang": "ko", "rd": "/"})
    assert resp.status_code == 403
    assert (
        "set-cookie" not in resp.headers
        or LANGUAGE_COOKIE not in (resp.headers["set-cookie"])
    )


async def test_pages_rendered_by_a_post_return_home(client: AsyncClient) -> None:
    page = await client.get("/")
    resp = await client.post(
        "/login",
        data={"csrf_token": _csrf(page.text), "username": "john", "password": "x"},
    )
    assert resp.status_code == 401
    assert 'name="rd" value="/"' in resp.text.split('action="/language"')[1]
