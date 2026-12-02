"""Typed extra user attributes (``extra_attributes`` / ``ldap.attributes.extra``)."""

from __future__ import annotations

import logging
from typing import Any

from app.infrastructure.config import ExtraAttributeConfig

logger = logging.getLogger(__name__)

_TRUE = {"true", "yes", "1", "on"}
_FALSE = {"false", "no", "0", "off"}


def _coerce(value: Any, value_type: str) -> Any:
    if value_type == "integer":
        if isinstance(value, bool):
            raise ValueError("boolean is not an integer")
        return int(value)
    if value_type == "boolean":
        if isinstance(value, bool):
            return value
        text = str(value).strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
        raise ValueError(f"{value!r} is not a boolean")
    if isinstance(value, dict | list):
        raise ValueError("not a scalar")
    return str(value)


def coerce_extra_attributes(
    username: str,
    raw: dict[str, Any],
    definitions: dict[str, ExtraAttributeConfig],
) -> dict[str, Any]:
    """Keep the defined attributes, typed. A bad value is dropped (logged), never fatal."""
    result: dict[str, Any] = {}
    for name, definition in definitions.items():
        value = raw.get(name)
        if value is None or value == []:
            continue
        values = value if isinstance(value, list) else [value]
        if not definition.multi_valued and len(values) > 1:
            logger.warning("user %s: attribute %s has several values", username, name)
            continue
        try:
            typed = [_coerce(v, definition.value_type) for v in values]
        except (TypeError, ValueError) as exc:
            logger.warning("user %s: attribute %s ignored (%s)", username, name, exc)
            continue
        result[name] = typed if definition.multi_valued else typed[0]
    return result
