# SPDX-License-Identifier: Apache-2.0
"""Reads a kubeconfig without using it.

A kubeconfig can name programs that kubectl starts to log in. They are shown to
the user first, so nothing here starts one. The file is read by kubectl itself:
another parser might overlook what kubectl understands.
"""

from __future__ import annotations

import hashlib
import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hlidskjalf_core.cluster.command import call
from hlidskjalf_core.errors import ClusterError


@dataclass(frozen=True)
class Context:
    """One entry of a kubeconfig. No credentials."""

    name: str
    server: str
    # The program that logs in, with its arguments. Empty if there is none.
    command: tuple[str, ...] = ()
    # What the program gets as its environment, as "NAME=value".
    environment: tuple[str, ...] = field(default=(), repr=False)
    # The certificate of the cluster is not checked, so anybody could answer.
    insecure: bool = False
    # The name in the certificate, if it is not the one in the address.
    tls_name: str = ""

    @property
    def shown_command(self) -> str:
        """As typed in a shell. The values of variables may be secret, so only their names."""
        names = [f"{entry.partition('=')[0]}=…" for entry in self.environment]
        return " ".join([*names, shlex.join(self.command)]) if self.command else ""

    @property
    def fingerprint(self) -> str:
        """Changes with everything that decides what is started. Empty without a program."""
        if not self.command:
            return ""
        text = json.dumps([self.command, self.environment])
        return hashlib.sha256(text.encode()).hexdigest()


def contexts(path: Path) -> list[Context]:
    """All contexts of a kubeconfig that name a cluster and a user in the same file."""
    if not path.is_file():
        # kubectl would treat it as an empty one.
        raise ClusterError("{path} does not exist.", kind="kubeconfig", path=path)
    text = call(["config", "view", "--kubeconfig", str(path.absolute()), "--output", "json"])
    try:
        data = json.loads(text)
        clusters = _named(data, "clusters", "cluster")
        users = _named(data, "users", "user")
        return [
            _context(name, entry, clusters, users)
            for name, entry in _named(data, "contexts", "context").items()
        ]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ClusterError("{path} is not a kubeconfig.", kind="kubeconfig", path=path) from exc


def context(path: Path, name: str) -> Context:
    for entry in contexts(path):
        if entry.name == name:
            return entry
    raise ClusterError(
        "The context {name} is not in {path}.", kind="kubeconfig", name=name, path=path
    )


def _named(data: Any, group: str, key: str) -> dict[str, Any]:
    return {str(entry["name"]): entry.get(key) or {} for entry in data[group] or ()}


def _context(name: str, entry: Any, clusters: dict[str, Any], users: dict[str, Any]) -> Context:
    cluster, user = (
        clusters.get(str(entry.get("cluster")), {}),
        users.get(str(entry.get("user")), {}),
    )
    program = user.get("exec") or {}
    command: tuple[str, ...] = ()
    environment: tuple[str, ...] = ()
    if program:
        command = (str(program["command"]), *(str(value) for value in program.get("args") or ()))
        environment = tuple(f"{e['name']}={e['value']}" for e in program.get("env") or ())
    return Context(
        name=name,
        server=str(cluster.get("server") or ""),
        command=command,
        environment=environment,
        insecure=bool(cluster.get("insecure-skip-tls-verify")),
        tls_name=str(cluster.get("tls-server-name") or ""),
    )
