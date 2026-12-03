"""Jinja2 environment shared by the HTML portal and the email notifier.

Templates live in ``app/templates`` (``web/`` for pages, ``email/`` for notifications).
Autoescaping is enabled for ``.html`` files.

Strings are translated with ``{{ _("…") }}`` / ``ngettext`` (Jinja's i18n extension,
new-style: ``_("Hi %(name)s", name=x)`` escapes ``x`` and formats after translating) in
the request's locale (``i18n.get_locale``).
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from app.infrastructure import i18n

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

template_env = Environment(
    loader=FileSystemLoader(TEMPLATES_DIR),
    autoescape=select_autoescape(["html", "xml"]),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    extensions=["jinja2.ext.i18n"],
)
template_env.install_gettext_callables(  # type: ignore[attr-defined]
    lambda message: i18n.translations(i18n.get_locale()).gettext(message),
    lambda singular, plural, n: i18n.translations(i18n.get_locale()).ngettext(
        singular, plural, n
    ),
    newstyle=True,
)
template_env.globals["current_locale"] = i18n.get_locale
template_env.globals["js_messages"] = i18n.js_messages
template_env.globals["languages"] = i18n.language_names()
