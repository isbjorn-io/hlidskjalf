# SPDX-License-Identifier: Apache-2.0
"""Asks one server for everything that is compared before and after an update."""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from hlidskjalf_core.change import jobs
from hlidskjalf_core.change.models import ContainerLook, Look, Unit
from hlidskjalf_core.collect import runner, service
from hlidskjalf_core.collect.models import HostSnapshot, ProbeStatus
from hlidskjalf_core.collect.service import HOST, PACKAGES, State
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.rating.rules import evaluate
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace

CHECK_SECONDS = 300
_LOCAL = ("127.", "::1", "[::1]")


def ask(
    workspace: Workspace,
    database: Database,
    host: str,
    manager: str,
    *,
    modules: Iterable[str] = (),
    credentials: Credentials | None = None,
    cancel: threading.Event | None = None,
) -> tuple[dict[str, Any], State | None]:
    """The answer of the worker, and a fresh snapshot, which is saved. Changes nothing."""
    states: list[State] = []

    def save(result: runner.Result) -> None:
        now = dt.datetime.now(dt.UTC)
        database.add_snapshot(result.host, HOST, now, result.document)
        if result.packages:
            database.confirm_snapshot(result.host, PACKAGES, now, result.packages)
        states.extend(service.states(database, [result.host]).values())

    with ThreadPoolExecutor(1) as pool:
        asked = pool.submit(
            jobs._ask,
            workspace,
            host,
            {"command": "check", "manager": manager, "modules": list(modules)},
            credentials,
            seconds=CHECK_SECONDS,
            cancel=cancel,
        )
        known = {host: credentials} if credentials else None
        runner.collect(workspace, [host], save, credentials=known, cancel=cancel)
        return asked.result(), states[0] if states else None


def look(
    workspace: Workspace, answer: dict[str, Any], state: State | None, now: dt.datetime
) -> Look | None:
    """What of it is compared, or None if a part of the answer is missing."""
    running = answer.get("running")
    if not running or not state or not state.snapshot.reachable:
        return None
    ports, ports_complete = _ports(state.snapshot)
    containers, containers_complete = _containers(state.snapshot)
    units = running["units"]
    return Look(
        at=now,
        boot=running["boot"],
        system=running["system"],
        units=None if units is None else {n: Unit.model_validate(u) for n, u in units.items()},
        config_files=running["config_files"],
        ports=ports,
        ports_complete=ports_complete,
        containers=containers,
        containers_complete=containers_complete,
        levels={
            rating.rule: rating.level
            for rating in evaluate(state, None, workspace.config.thresholds, now)
        },
    )


def _ports(snapshot: HostSnapshot) -> tuple[list[str] | None, bool]:
    block = snapshot.listening_sockets
    if not block.usable:
        return None, False
    found = {
        f"{entry.proto} {entry.port}" + (" (local)" if entry.local_addr.startswith(_LOCAL) else "")
        for entry in block.items.items
        if entry.port is not None and entry.proto.startswith(("tcp", "udp"))
    }
    return sorted(found), block.items.total <= len(block.items.items)


def _containers(snapshot: HostSnapshot) -> tuple[dict[str, ContainerLook] | None, bool]:
    block = snapshot.containers
    if not block.usable:
        # Without an engine there is nothing to list, which is an answer, too.
        nothing = block.status is ProbeStatus.UNSUPPORTED and not block.missing_privilege
        return ({} if nothing else None), nothing
    found = {
        entry.name: ContainerLook(
            state=entry.state, health=entry.health or "", policy=entry.restart_policy
        )
        for entry in block.containers.items
    }
    complete = block.containers.total <= len(block.containers.items)
    return found, complete and block.status is ProbeStatus.OK and not block.missing_privilege


def names(listed: Iterable[str]) -> str:
    listed = list(listed)
    return ", ".join(listed[:10]) + (", …" if len(listed) > 10 else "")


def short(text: str) -> str:
    return " ".join(text.split())[:300]
