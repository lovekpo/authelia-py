"""ORM model conventions that would otherwise only show up on a production MySQL."""

from __future__ import annotations

from sqlalchemy import DateTime

import app.infrastructure.orm_registry  # noqa: F401  (registers all ORM models)
from app.infrastructure.database import Base


def test_timestamps_are_set_by_the_app_in_utc() -> None:
    # MySQL's NOW() follows the server/session time zone (often KST on managed MySQL)
    # while the app stores naive UTC (clock.utcnow): a server-side default alone would
    # put those columns hours off. Keep server_default only as a fallback for raw SQL.
    offenders = [
        f"{table.name}.{column.name}"
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, DateTime)
        and (
            (column.server_default is not None and column.default is None)
            or (column.server_onupdate is not None and column.onupdate is None)
        )
    ]
    assert offenders == []
