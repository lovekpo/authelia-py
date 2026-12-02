"""LDAP user backend (ldap3). Blocking calls run in worker threads.

Filter placeholders (Authelia-compatible):
  users_filter:  ``{username_attribute}``, ``{mail_attribute}``,
                 ``{display_name_attribute}``, ``{input}``
  groups_filter: ``{input}``, ``{username}``, ``{dn}``
All user-supplied values are escaped with RFC 4515 rules.
"""

from __future__ import annotations

import asyncio
import ssl

from ldap3 import SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPException
from ldap3.utils.conv import escape_filter_chars

from app.domain.user.repositories.attributes import coerce_extra_attributes
from app.domain.user.repositories.user_backend import UserBackendError
from app.domain.user.schemas.user import UserDetailsSchema
from app.infrastructure.config import LDAPConfig


class LDAPUserRepository:
    def __init__(self, config: LDAPConfig) -> None:
        self._config = config

    # ---- connection helpers ------------------------------------------------------------

    def _server(self) -> Server:
        tls = None
        address = self._config.address
        if address.startswith("ldaps://") or self._config.start_tls:
            validate = (
                ssl.CERT_NONE if self._config.tls_skip_verify else ssl.CERT_REQUIRED
            )
            tls = Tls(validate=validate)
        return Server(
            address,
            use_ssl=address.startswith("ldaps://"),
            tls=tls,
            connect_timeout=int(self._config.timeout.total_seconds()),
        )

    def _connect(self, user: str, password: str) -> Connection:
        conn = Connection(
            self._server(),
            user=user,
            password=password,
            receive_timeout=int(self._config.timeout.total_seconds()),
            raise_exceptions=True,
            read_only=False,
        )
        conn.open()
        if self._config.start_tls:
            conn.start_tls()
        conn.bind()
        return conn

    def _service_connection(self) -> Connection:
        try:
            return self._connect(
                self._config.user, self._config.password.get_secret_value()
            )
        except LDAPException as exc:
            raise UserBackendError(f"ldap service bind failed: {exc}") from exc

    def _dn(self, additional: str) -> str:
        return ",".join(p for p in (additional, self._config.base_dn) if p)

    def _users_filter(self, value: str) -> str:
        attrs = self._config.attributes
        return self._config.users_filter.format(
            username_attribute=attrs.username,
            mail_attribute=attrs.mail,
            display_name_attribute=attrs.display_name,
            input=escape_filter_chars(value),
        )

    def _search_user(self, conn: Connection, username: str) -> tuple[str, dict] | None:
        attrs = self._config.attributes
        conn.search(
            self._dn(self._config.additional_users_dn),
            self._users_filter(username),
            search_scope=SUBTREE,
            attributes=[
                attrs.username,
                attrs.display_name,
                attrs.mail,
                attrs.member_of,
                *attrs.extra,
            ],
            size_limit=2,
        )
        if len(conn.entries) != 1:  # 0 = unknown, >1 = ambiguous filter → refuse
            return None
        entry = conn.entries[0]
        return entry.entry_dn, entry.entry_attributes_as_dict

    def _groups(self, conn: Connection, username: str, dn: str) -> list[str]:
        attrs = self._config.attributes
        group_filter = self._config.groups_filter.format(
            input=escape_filter_chars(username),
            username=escape_filter_chars(username),
            dn=escape_filter_chars(dn),
        )
        conn.search(
            self._dn(self._config.additional_groups_dn),
            group_filter,
            search_scope=SUBTREE,
            attributes=[attrs.group_name],
        )
        groups: list[str] = []
        for entry in conn.entries:
            values = entry.entry_attributes_as_dict.get(attrs.group_name) or []
            groups.extend(str(v) for v in values[:1])
        return groups

    @staticmethod
    def _first(values: dict, key: str) -> str:
        found = values.get(key) or []
        return str(found[0]) if found else ""

    # ---- UserBackend -------------------------------------------------------------------

    def _check_password_sync(self, username: str, password: str) -> bool:
        if (
            not password
        ):  # an empty password would be an unauthenticated (anonymous) bind
            return False
        conn = self._service_connection()
        try:
            found = self._search_user(conn, username)
        except LDAPException as exc:
            raise UserBackendError(f"ldap search failed: {exc}") from exc
        finally:
            conn.unbind()
        if found is None:
            return False
        try:
            user_conn = self._connect(found[0], password)
        except LDAPBindError:
            return False
        except LDAPException as exc:
            raise UserBackendError(f"ldap user bind failed: {exc}") from exc
        user_conn.unbind()
        return True

    async def check_password(self, username: str, password: str) -> bool:
        return await asyncio.to_thread(self._check_password_sync, username, password)

    def _details_sync(self, username: str) -> UserDetailsSchema | None:
        attrs = self._config.attributes
        conn = self._service_connection()
        try:
            found = self._search_user(conn, username)
            if found is None:
                return None
            dn, values = found
            canonical = self._first(values, attrs.username) or username
            groups = self._groups(conn, canonical, dn)
        except LDAPException as exc:
            raise UserBackendError(f"ldap lookup failed: {exc}") from exc
        finally:
            conn.unbind()
        return UserDetailsSchema(
            username=canonical,
            display_name=self._first(values, attrs.display_name) or canonical,
            emails=[str(v) for v in values.get(attrs.mail) or []],
            groups=groups,
            extra=coerce_extra_attributes(
                canonical,
                {
                    item.name: values.get(ldap_name)
                    for ldap_name, item in attrs.extra.items()
                },
                {item.name: item for item in attrs.extra.values()},
            ),
        )

    async def get_details(self, username: str) -> UserDetailsSchema | None:
        return await asyncio.to_thread(self._details_sync, username)

    def _update_password_sync(self, username: str, new_password: str) -> None:
        conn = self._service_connection()
        try:
            found = self._search_user(conn, username)
            if found is None:
                raise UserBackendError(f"user {username!r} not found")
            if self._config.implementation == "activedirectory":
                ok = conn.extend.microsoft.modify_password(found[0], new_password)
            else:
                ok = conn.extend.standard.modify_password(
                    found[0], new_password=new_password
                )
            if not ok:
                raise UserBackendError(f"ldap password modify failed: {conn.result}")
        except LDAPException as exc:
            raise UserBackendError(f"ldap password modify failed: {exc}") from exc
        finally:
            conn.unbind()

    async def update_password(self, username: str, new_password: str) -> None:
        await asyncio.to_thread(self._update_password_sync, username, new_password)

    async def ping(self) -> None:
        def _ping() -> None:
            self._service_connection().unbind()

        await asyncio.to_thread(_ping)
