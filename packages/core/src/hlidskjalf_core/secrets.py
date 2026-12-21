# SPDX-License-Identifier: Apache-2.0
"""Credentials. Workspace files only contain names, the values live in a store."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Protocol

import secretstorage
from jeepney import DBusErrorResponse
from secretstorage.exceptions import SecretStorageException

from hlidskjalf_core.errors import SecretsUnavailable
from hlidskjalf_core.workspace import Workspace


class SecretStore(Protocol):
    """What the rest of the code relies on. Other backends can be added behind it."""

    def get(self, workspace_id: str, name: str) -> str | None: ...

    def set(self, workspace_id: str, name: str, value: str) -> None: ...

    def delete(self, workspace_id: str, name: str) -> None: ...

    def names(self, workspace_id: str) -> set[str]: ...


def missing(workspace: Workspace, store: SecretStore) -> list[str]:
    """Entries the workspace expects but this computer does not have yet."""
    if not workspace.config.secrets:
        return []
    present = store.names(workspace.id)
    return [name for name in workspace.config.secrets if name not in present]


class SecretServiceStore:
    """The desktop keyring (KWallet, GNOME Keyring) through the Secret Service API."""

    _APPLICATION = {"application": "hlidskjalf"}

    def get(self, workspace_id: str, name: str) -> str | None:
        with self._collection() as collection:
            for item in collection.search_items(self._attributes(workspace_id, name)):
                return item.get_secret().decode("utf-8")
        return None

    def set(self, workspace_id: str, name: str, value: str) -> None:
        with self._collection() as collection:
            collection.create_item(
                f"Hlidskjalf: {name}",
                self._attributes(workspace_id, name),
                value.encode("utf-8"),
                replace=True,
            )

    def delete(self, workspace_id: str, name: str) -> None:
        with self._collection() as collection:
            for item in list(collection.search_items(self._attributes(workspace_id, name))):
                item.delete()

    def names(self, workspace_id: str) -> set[str]:
        with self._collection() as collection:
            items = collection.search_items(self._attributes(workspace_id))
            return {item.get_attributes().get("name", "") for item in items} - {""}

    def _attributes(self, workspace_id: str, name: str | None = None) -> dict[str, str]:
        attributes = self._APPLICATION | {"workspace": workspace_id}
        return attributes if name is None else attributes | {"name": name}

    @contextmanager
    def _collection(self) -> Iterator[secretstorage.Collection]:
        try:
            connection = secretstorage.dbus_init()
        except (SecretStorageException, OSError, KeyError) as exc:
            raise SecretsUnavailable(
                "The desktop keyring is not available: {reason}", reason=exc
            ) from exc
        try:
            collection = secretstorage.get_default_collection(connection)
            if collection.is_locked() and collection.unlock():
                raise SecretsUnavailable("The desktop keyring is locked.")
            yield collection
        except (SecretStorageException, DBusErrorResponse, OSError) as exc:
            raise SecretsUnavailable(
                "The desktop keyring is not available: {reason}", reason=exc
            ) from exc
        finally:
            connection.close()
