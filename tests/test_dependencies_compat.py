"""Guards against driver combinations that only break on a real MySQL server."""

from aiomysql.connection import Connection


def test_aiomysql_escapes_bytes_parameters() -> None:
    # aiomysql escapes bytes with pymysql.converters.escape_bytes_prefixed; PyMySQL
    # 1.2.1+ replaced it with a placeholder string, so every LargeBinary write failed
    # with "TypeError: 'str' object is not callable" (SQLite tests can't see this).
    connection = Connection.__new__(Connection)
    assert connection.escape(b"\x00ab'") == "_binary'\\0ab\\''"
