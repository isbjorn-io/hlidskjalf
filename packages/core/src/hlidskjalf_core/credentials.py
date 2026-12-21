# SPDX-License-Identifier: Apache-2.0
"""SSH and sudo passwords for servers.

A workspace only lists the names of its entries, for example "ssh:all",
"sudo:group:web" or "sudo:host:web1". The closest match applies: server, then
group, then all.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.workspace import WORKSPACE_FILE, Workspace

KINDS = ("ssh", "sudo")


@dataclass(frozen=True)
class Credentials:
    ssh: str | None = field(default=None, repr=False)
    sudo: str | None = field(default=None, repr=False)


def entry_name(kind: str, *, host: str = "", group: str = "") -> str:
    if host:
        return f"{kind}:host:{host}"
    return f"{kind}:group:{group}" if group else f"{kind}:all"


def for_hosts(
    workspace: Workspace, store: SecretStore, hosts: Iterable[Host]
) -> dict[str, Credentials]:
    """The passwords for each server that has any. The keyring is only opened if needed."""
    names = set(workspace.config.secrets)
    values: dict[str, str | None] = {}

    def find(kind: str, host: Host) -> str | None:
        candidates = [entry_name(kind, host=host.name)]
        # Among several groups the alphabetically last one wins, as in Ansible.
        candidates += [entry_name(kind, group=group) for group in sorted(host.groups, reverse=True)]
        candidates.append(entry_name(kind))
        name = next((name for name in candidates if name in names), None)
        if name and name not in values:
            values[name] = store.get(workspace.id, name)
        return values[name] if name else None

    found = {host.name: Credentials(find("ssh", host), find("sudo", host)) for host in hosts}
    return {name: known for name, known in found.items() if known != Credentials()}


def save(workspace: Workspace, store: SecretStore, name: str, value: str) -> Workspace:
    """Put the value into the keyring and the name into workspace.yaml."""
    store.set(workspace.id, name, value)
    file = YamlFile(workspace.root / WORKSPACE_FILE)
    names = file.data.get("secrets") or []
    if name not in names:
        names.append(name)
        file.data["secrets"] = names
        file.save()
    return workspaces.load(workspace.root)


def remove(workspace: Workspace, store: SecretStore, name: str) -> Workspace:
    store.delete(workspace.id, name)
    file = YamlFile(workspace.root / WORKSPACE_FILE)
    names = file.data.get("secrets") or []
    if name in names:
        names.remove(name)
        file.save()
    return workspaces.load(workspace.root)
