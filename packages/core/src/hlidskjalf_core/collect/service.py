# SPDX-License-Identifier: Apache-2.0
"""Queries the servers of a workspace and keeps the answers in its database."""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from hlidskjalf_core import credentials, inventory
from hlidskjalf_core.collect import runner
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace

HOST = "host"
PACKAGES = "packages"

# Trying the same wrong password again every few minutes gets accounts locked
# and addresses blocked. These servers are only asked again on request.
REJECTED = frozenset({"ssh_auth", "sudo"})


@dataclass(frozen=True)
class State:
    """The latest answer of a server, or the reason why there is none."""

    host: str
    collected_at: dt.datetime
    snapshot: HostSnapshot
    # Why there is no list of installed packages, empty if there is one.
    packages_missing: str = ""
    # Kernel modules that this app has blocked there, with the vulnerabilities.
    blocks: Mapping[str, list[str]] = field(default_factory=dict)


def refresh(
    workspace: Workspace,
    database: Database,
    store: SecretStore,
    on_state: Callable[[State], None],
    *,
    automatic: bool = False,
    cancel: threading.Event | None = None,
) -> None:
    """Ask all servers. Each answer is saved before it is passed on."""
    hosts = inventory.read_hosts(workspace)
    if automatic:
        known = states(database, [host.name for host in hosts])
        hosts = [
            host
            for host in hosts
            if host.name not in known or known[host.name].snapshot.error_kind not in REJECTED
        ]

    def save(result: runner.Result) -> None:
        now = dt.datetime.now(dt.UTC)
        # Our own clock: the one on the server may be wrong.
        database.add_snapshot(result.host, HOST, now, result.document)
        if result.packages:
            database.confirm_snapshot(result.host, PACKAGES, now, result.packages)
        on_state(_state(database, result.host, now, result.document))

    runner.collect(
        workspace,
        [host.name for host in hosts],
        save,
        credentials=credentials.for_hosts(workspace, store, hosts),
        cancel=cancel,
    )


def states(database: Database, hosts: Iterable[str]) -> dict[str, State]:
    """What is known about the servers. Those never asked are missing."""
    found = {}
    for host in hosts:
        if latest := database.latest_snapshot(host, HOST):
            found[host] = _state(database, host, *latest)
    return found


def _state(database: Database, host: str, collected_at: dt.datetime, document: dict) -> State:
    snapshot = parse_document(document, host=host)
    missing = str(document.get("packages_missing") or "")
    return State(host, collected_at, snapshot, missing, database.blocks(host))
