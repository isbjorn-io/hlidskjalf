# SPDX-License-Identifier: Apache-2.0
"""SSH and sudo passwords for servers, and logins for registries of images.

A workspace only lists the names of its entries, for example "ssh:all",
"sudo:group:web" or "sudo:host:web1". The closest match applies: server, then
group, then all. Logins for registries are named after the registry, as in
"registry:ghcr.io", and hold user name and password together. Tokens for GitLab
are named after the host in the URLs of the repositories, as in
"gitlab:gitlab.example.com", and hold the address of the API if it differs.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.cve.trivy import Login
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.gitlab import Access, address_of
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.workspace import WORKSPACE_FILE, Workspace

KINDS = ("ssh", "sudo")
REGISTRY = "registry"
GITLAB = "gitlab"
# The token of the LLM, if it needs one. One per workspace.
LLM = "llm"
# Where an image without a registry in its name comes from.
DOCKER_HUB = "docker.io"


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


def registry_of(image: str) -> str:
    """The registry of an image name, as Docker understands it."""
    first, slash, _ = image.partition("/")
    if not slash or not ("." in first or ":" in first or first == "localhost"):
        return DOCKER_HUB
    return DOCKER_HUB if first in ("index.docker.io", "registry-1.docker.io") else first.lower()


def registry_entry(registry: str) -> str:
    return f"{REGISTRY}:{registry.lower()}"


def login_value(username: str, password: str) -> str:
    return json.dumps({"username": username, "password": password})


def logins(workspace: Workspace, store: SecretStore) -> Callable[[str], Login | None]:
    """The login for the registry of an image. The keyring is only opened when there is one."""
    names = set(workspace.config.secrets)
    known: dict[str, Login | None] = {}

    def find(image: str) -> Login | None:
        name = registry_entry(registry_of(image))
        if name not in names:
            return None
        if name not in known:
            value = store.get(workspace.id, name)
            try:
                data = json.loads(value) if value else None
                known[name] = Login(str(data["username"]), str(data["password"])) if data else None
            except (ValueError, KeyError, TypeError):
                known[name] = None
        return known[name]

    return find


def gitlab_entry(host: str) -> str:
    return f"{GITLAB}:{host.lower()}"


def gitlab_value(token: str, address: str = "") -> str:
    return json.dumps({"token": token, "address": address})


def gitlab_access(workspace: Workspace, store: SecretStore) -> Callable[[str], Access | None]:
    """The access to the GitLab of a host. The keyring is only opened when there is one."""
    names = set(workspace.config.secrets)
    known: dict[str, Access | None] = {}

    def find(host: str) -> Access | None:
        name = gitlab_entry(host)
        if name not in names:
            return None
        if name not in known:
            value = store.get(workspace.id, name)
            try:
                data = json.loads(value) if value else None
                known[name] = (
                    Access(address_of(host, str(data.get("address") or "")), str(data["token"]))
                    if data
                    else None
                )
            except (ValueError, KeyError, TypeError, AttributeError):
                known[name] = None
        return known[name]

    return find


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
