# SPDX-License-Identifier: Apache-2.0
"""The servers of a workspace.

Reading always goes through Ansible, so any inventory below `inventory/` works.
Hlidskjalf itself only writes `inventory/hosts.yaml`.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hlidskjalf_core import ansible
from hlidskjalf_core.errors import InventoryError
from hlidskjalf_core.files import YamlFile, write_atomic
from hlidskjalf_core.plaintext import without_secrets
from hlidskjalf_core.workspace import Workspace

# No leading dash: these values become arguments of ssh. No brackets, commas or
# colons in names: Ansible reads those as ranges and patterns.
_HOST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_ADDRESS = re.compile(r"[A-Za-z0-9_:][A-Za-z0-9_.:%-]*")
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@\\-]*")
_GROUP = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Whether a server can be reached from the internet. Only the user knows that.
EXPOSED = "hlid_exposed"
_RESERVED_GROUPS = {"all", "ungrouped", "_meta"}


@dataclass(frozen=True)
class Host:
    name: str
    address: str = ""
    user: str = ""
    port: int | None = None
    groups: tuple[str, ...] = ()
    exposed: bool = False
    # Where the private key for SSH lies, as written in the inventory. Never the key itself.
    key: str = ""


@dataclass
class ImportResult:
    added: list[str] = field(default_factory=list)
    already_present: list[str] = field(default_factory=list)
    # Variables left out because they contain credentials, for example "web1: ansible_password".
    secrets_left_out: list[str] = field(default_factory=list)
    # Existing group variables that were kept although the import has other values.
    kept_group_vars: list[str] = field(default_factory=list)


def read_hosts(workspace: Workspace) -> list[Host]:
    if not workspace.inventory_dir.is_dir():
        return []
    data = ansible.inventory(workspace.inventory_dir, cwd=workspace.root)
    hostvars = data.get("_meta", {}).get("hostvars", {})
    members = {
        group: _members(data, group, set()) for group in data if group not in _RESERVED_GROUPS
    }
    names = _members(data, "all", set()) | set(hostvars)
    return [
        Host(
            name=name,
            address=str(hostvars.get(name, {}).get("ansible_host", "")),
            user=str(hostvars.get(name, {}).get("ansible_user", "")),
            port=_port(hostvars.get(name, {}).get("ansible_port")),
            groups=tuple(sorted(group for group, hosts in members.items() if name in hosts)),
            exposed=hostvars.get(name, {}).get(EXPOSED) is True,
            key=str(
                hostvars.get(name, {}).get("ansible_ssh_private_key_file")
                or hostvars.get(name, {}).get("ansible_private_key_file")
                or ""
            ),
        )
        for name in sorted(names)
    ]


def ssh_command(workspace: Workspace, name: str) -> list[str]:
    """The call that opens a shell on a server, with the connection settings Ansible uses.

    Has to run in the workspace folder, because paths may be relative to it.
    """
    data = ansible.inventory(workspace.inventory_dir, cwd=workspace.root)
    hostvars = data.get("_meta", {}).get("hostvars", {})
    if name not in _members(data, "all", set()) | set(hostvars):
        raise InventoryError("{host} is not in the inventory.", host=name)
    variables = hostvars.get(name, {})

    def value(*keys: str) -> str:
        for key in keys:
            if (found := variables.get(key)) not in (None, ""):
                if "{{" in str(found) or "{%" in str(found):
                    raise InventoryError(
                        "The terminal cannot evaluate the template in {key} of {host}.",
                        key=key,
                        host=name,
                    )
                return str(found)
        return ""

    connection = value("ansible_connection")
    if connection not in ("", "ssh", "smart", "ansible.builtin.ssh"):
        raise InventoryError("{host} is not connected by SSH.", host=name)
    command = ["ssh"]
    for keys in (("ansible_ssh_args",), ("ansible_ssh_common_args",), ("ansible_ssh_extra_args",)):
        try:
            command += shlex.split(value(*keys))
        except ValueError as exc:
            raise InventoryError(
                "{key} of {host} is invalid: {reason}", key=keys[0], host=name, reason=exc
            ) from exc
    if port := value("ansible_port", "ansible_ssh_port"):
        command += ["-p", port]
    if user := value("ansible_user", "ansible_ssh_user"):
        command += ["-l", user]
    if key := value("ansible_ssh_private_key_file", "ansible_private_key_file"):
        command += ["-i", str(Path(key).expanduser())]
    return [*command, "--", value("ansible_host", "ansible_ssh_host") or name]


def set_exposed(workspace: Workspace, name: str, exposed: bool) -> None:
    """Note in hosts.yaml whether a server can be reached from the internet."""
    file = _open_hosts_file(workspace)
    entry = _defined(file.data, name)
    if entry is None:
        raise InventoryError(
            "{host} is not defined in hosts.yaml. Set {key} by hand.", host=name, key=EXPOSED
        )
    hosts, variables = entry
    if variables is None:
        variables = hosts[name] = {}
    variables[EXPOSED] = exposed
    file.save()


def _defined(node: Any, name: str) -> tuple[dict, dict | None] | None:
    """The `hosts:` section and variables of a host, preferably where it already has some."""
    found = None
    for body in node.values() if isinstance(node, dict) else ():
        if not isinstance(body, dict):
            continue
        hosts = body.get("hosts")
        candidates = [_defined(body.get("children"), name)]
        if isinstance(hosts, dict) and name in hosts and isinstance(hosts[name], dict | None):
            candidates.insert(0, (hosts, hosts[name]))
        for candidate in candidates:
            if candidate and (found is None or (candidate[1] and not found[1])):
                found = candidate
    return found


def _members(data: dict[str, Any], group: str, seen: set[str]) -> set[str]:
    if group in seen:
        return set()
    seen.add(group)
    body = data.get(group, {})
    found = set(body.get("hosts", []))
    for child in body.get("children", []):
        found |= _members(data, child, seen)
    return found


def _port(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def add_host(workspace: Workspace, host: Host) -> None:
    if host.name in {known.name for known in read_hosts(workspace)}:
        raise InventoryError("{host} already exists in this workspace.", host=host.name)
    add_hosts(workspace, [host])


def add_hosts(workspace: Workspace, hosts: Iterable[Host]) -> ImportResult:
    """Add several servers at once. Those already present stay as they are."""
    hosts = list(hosts)
    for host in hosts:
        _check(host)
        if host.key:
            check_key(workspace, host.key)
    present = {known.name for known in read_hosts(workspace)}
    file = _open_hosts_file(workspace)
    result = ImportResult()
    for host in hosts:
        if host.name in present:
            result.already_present.append(host.name)
            continue
        variables: dict[str, Any] = {}
        if host.address:
            variables["ansible_host"] = host.address
        if host.user:
            variables["ansible_user"] = host.user
        if host.port is not None:
            variables["ansible_port"] = host.port
        if host.key:
            variables["ansible_ssh_private_key_file"] = host.key
        _put(file, host.name, variables, host.groups)
        present.add(host.name)
        result.added.append(host.name)
    if result.added:
        file.save()
    return result


def check_key(workspace: Workspace, key: str) -> None:
    """Whether SSH can use the key at this place. The key itself is not read."""
    if key.startswith("-") or "\n" in key or "{{" in key:
        raise InventoryError("“{value}” is not a valid path for a key.", value=key)
    if key.endswith(".pub"):
        raise InventoryError(
            "{path} is a public key. The private key has the same name without .pub.", path=key
        )
    path = Path(key).expanduser()
    if not path.is_absolute():
        path = workspace.root / path  # Ansible runs in the workspace folder
    if not path.is_file():
        raise InventoryError("There is no key at {path}.", path=key)
    if path.stat().st_mode & 0o077:
        raise InventoryError(
            "Others can read the key {path}, so SSH does not use it. "
            "chmod 600 with the path of the key restricts it to its owner.",
            path=key,
        )


def remove_host(workspace: Workspace, name: str) -> None:
    file = _open_hosts_file(workspace)
    if not _drop(file.data, name):
        raise InventoryError(
            "{host} is not defined in hosts.yaml and has to be removed by hand.", host=name
        )
    file.save()


def add_ssh_aliases(workspace: Workspace, aliases: Iterable[str]) -> ImportResult:
    """Add hosts by their ssh alias only. OpenSSH keeps supplying address, user and jump hosts."""
    present = {host.name for host in read_hosts(workspace)}
    file = _open_hosts_file(workspace)
    result = ImportResult()
    for alias in dict.fromkeys(aliases):
        _check(Host(name=alias))
        if alias in present:
            result.already_present.append(alias)
            continue
        _put(file, alias, {}, ())
        result.added.append(alias)
    if result.added:
        file.save()
    return result


def import_inventory(workspace: Workspace, source: Path) -> ImportResult:
    """Copy hosts, groups and variables of another inventory into hosts.yaml."""
    source = source.expanduser().absolute()
    data = ansible.inventory(source, cwd=source.parent, export=True)
    present = {host.name for host in read_hosts(workspace)}
    file = _open_hosts_file(workspace)
    result = ImportResult()

    hostvars = data.get("_meta", {}).get("hostvars", {})
    names = sorted(_members(data, "all", set()) | set(hostvars))
    for name in names:
        _check(Host(name=name))
        if name in present:
            result.already_present.append(name)
            continue
        variables, dropped = without_secrets(_plain(hostvars.get(name, {})))
        result.secrets_left_out += [f"{name}: {key}" for key in dropped]
        _put(file, name, variables, ())
        result.added.append(name)

    for group, body in data.items():
        if group in {"_meta", "ungrouped"}:
            continue
        children = [child for child in body.get("children", []) if child != "ungrouped"]
        members = [host for host in body.get("hosts", []) if host in result.added]
        variables, dropped = without_secrets(_plain(body.get("vars", {})))
        result.secrets_left_out += [f"{group}: {key}" for key in dropped]
        if group == "all":
            target = _section(file.data, "all")
        else:
            top = _section(_section(file.data, "all"), "children")
            target = _section(top, group)
            for child in children:
                _section(target, "children").setdefault(child, None)
            for host in members:
                _section(target, "hosts").setdefault(host, None)
        for key, value in variables.items():
            existing = _section(target, "vars")
            if key in existing and existing[key] != value:
                result.kept_group_vars.append(f"{group}: {key}")
            else:
                existing[key] = value
    file.save()
    return result


def _plain(value: Any) -> Any:
    """Undo the markers Ansible adds when it exports values as JSON."""
    if isinstance(value, dict):
        if set(value) == {"__ansible_unsafe"}:
            return value["__ansible_unsafe"]
        return {key: _plain(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_plain(child) for child in value]
    return value


def _check(host: Host) -> None:
    if not _HOST.fullmatch(host.name):
        raise InventoryError("“{value}” is not a valid server name.", value=host.name)
    if host.address and not _ADDRESS.fullmatch(host.address):
        raise InventoryError("“{value}” is not a valid address.", value=host.address)
    if host.user and not _USER.fullmatch(host.user):
        raise InventoryError("“{value}” is not a valid user name.", value=host.user)
    if host.port is not None and not 1 <= host.port <= 65535:
        raise InventoryError("“{value}” is not a valid port.", value=host.port)
    for group in host.groups:
        if not _GROUP.fullmatch(group) or group in _RESERVED_GROUPS:
            raise InventoryError(
                "“{value}” is not a valid group name. Letters, digits and underscores are allowed.",
                value=group,
            )


def _open_hosts_file(workspace: Workspace) -> YamlFile:
    path = workspace.hosts_file
    if not path.exists():
        path.parent.mkdir(exist_ok=True)
        write_atomic(path, "all:\n  hosts: {}\n")
    file = YamlFile(path)
    if file.data is None:
        file.data = {}
    if not isinstance(file.data, dict):
        raise InventoryError("{path} must contain key-value pairs.", path=path)
    return file


def _section(parent: dict, key: str) -> dict:
    """The mapping below a key. `hosts:` without a value is common and means empty."""
    value = parent.get(key)
    if value is None:
        value = parent[key] = {}
    if not isinstance(value, dict):
        raise InventoryError("“{key}” in hosts.yaml must contain key-value pairs.", key=key)
    if not value and hasattr(value, "fa"):
        value.fa.set_block_style()  # "hosts: {}" would otherwise stay on one line forever
    return value


def _put(file: YamlFile, name: str, variables: dict[str, Any], groups: Iterable[str]) -> None:
    everything = _section(file.data, "all")
    _section(everything, "hosts")[name] = variables or None
    for group in groups:
        _section(_section(_section(everything, "children"), group), "hosts")[name] = None


def _drop(node: Any, name: str) -> bool:
    """Remove a host from every `hosts:` section below a node."""
    if not isinstance(node, dict):
        return False
    removed = False
    for body in node.values():
        if not isinstance(body, dict):
            continue
        hosts = body.get("hosts")
        if isinstance(hosts, dict) and name in hosts:
            del hosts[name]
            removed = True
        removed = _drop(body.get("children"), name) or removed
    return removed
