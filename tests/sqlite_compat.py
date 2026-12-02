"""SQLite translations for MySQL-only SQL used by repositories (tests run on SQLite).

Repositories target MySQL directly, without dialect branches. When a repository needs a
MySQL-only construct, teach SQLite to accept it here (as wanted-iam does), not in app code.
Currently no MySQL-specific constructs are used; this module is the designated place.
"""

from __future__ import annotations

from sqlalchemy import Engine, event


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_connection, connection_record) -> None:  # type: ignore[no-untyped-def]
    module = type(dbapi_connection).__module__
    if "sqlite" in module:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
