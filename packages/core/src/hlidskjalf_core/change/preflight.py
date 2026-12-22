# SPDX-License-Identifier: Apache-2.0
"""Looks at a server right before an update.

Every check ends with passed, warning, blocked or unknown. What could not be
looked at is unknown and never passed.
"""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Iterator
from typing import Any

from hlidskjalf_core.change import observe, policies
from hlidskjalf_core.change.models import Check, Look, Plan, Preflight, Result
from hlidskjalf_core.change.policies import HostPolicies
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.nodes import drain
from hlidskjalf_core.rating.rules import evaluate
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

MIB = 1024**2
# Space for a new kernel and what is built from it, which can reach 150 MB.
KERNEL_BYTES = 200 * MIB
# Less than this left over is worth a warning.
SPARE_BYTES = 500 * MIB
SPARE_INODES = 20000

_PASSED, _WARNING = Result.PASSED, Result.WARNING
_BLOCKED, _UNKNOWN = Result.BLOCKED, Result.UNKNOWN
_ORDER = (_BLOCKED, _WARNING, _UNKNOWN, _PASSED)
Found = Iterator[tuple[Result, Text]]


def check(
    workspace: Workspace,
    database: Database,
    plan: Plan,
    *,
    credentials: Credentials | None = None,
    cancel: threading.Event | None = None,
    trust: Trust | None = None,
) -> Preflight:
    """Ask the server and look at the policies. Nothing is changed.

    A server that is a node of a cluster is also looked at there, with `trust` for the
    login programs of its kubeconfig. Without it, that part stays unknown.

    The fresh state of the server is saved, too. It is what the state after the
    update can be compared with.
    """
    host = plan.host
    answer, state = observe.ask(
        workspace,
        database,
        host,
        plan.manager,
        modules=[module.name for module in plan.modules],
        credentials=credentials,
        cancel=cancel,
    )
    now = dt.datetime.now(dt.UTC)
    try:
        rules: HostPolicies | HlidError = policies.for_host(workspace, host, now)
    except HlidError as exc:
        rules = exc
    node = list(drain.checks(workspace, plan.node, trust, now)) if plan.node else None
    return judge(workspace, plan, answer, state, rules, now, node)


def judge(
    workspace: Workspace,
    plan: Plan,
    answer: dict[str, Any],
    state: State | None,
    rules: HostPolicies | HlidError,
    now: dt.datetime,
    node: list[tuple[Result, Text]] | None = None,
) -> Preflight:
    checked = answer["state"] == "checked"
    before = observe.look(workspace, answer, state, now)
    if state and not state.snapshot.reachable:
        state = None
    ratings = {
        rating.rule: rating for rating in evaluate(state, None, workspace.config.thresholds, now)
    }
    found = {
        "reachable": _reachable(answer),
        "rights": _rights(answer),
        "plan": _plan(plan),
        "lock": _lock(rules),
        "window": _window(rules, now),
        "held": _held(plan, rules),
        "package_data": _package_data(plan),
        "busy": _busy(answer) if checked else _not_asked(),
        "packages": _packages(answer) if checked else _not_asked(),
        "space": _space(plan, answer["space"]) if checked else _not_asked(),
        "services": _services(state, ratings["services"], before) if state else _not_asked(),
        "backup": _rated(ratings["backup"]) if state else _not_asked(),
        "automation": _automation(state) if state else _not_asked(),
        "module": _modules(plan, answer["modules"]) if checked else _not_asked(),
        "node": iter(node) if node else _not_asked(),
    }
    checks = []
    for name in plan.checks:
        results = sorted(found[name], key=lambda entry: _ORDER.index(entry[0]))
        if results[0][0] is not _PASSED:
            results = [entry for entry in results if entry[0] is not _PASSED]
        checks += [Check(name=name, result=result, text=text) for result, text in results]
    return Preflight(plan=plan.id, host=plan.host, checked_at=now, checks=checks, before=before)


def _not_asked() -> Found:
    yield _UNKNOWN, Text("The server did not answer this question.")


# --- the server answers, and we may change it ---------------------------------


def _reachable(answer: dict[str, Any]) -> Found:
    if answer["state"] == "unreachable":
        reason = answer.get("reason") or "?"
        yield _BLOCKED, Text("The server does not answer: {reason}", reason=reason)
    else:
        yield _PASSED, Text("The server answers.")


def _rights(answer: dict[str, Any]) -> Found:
    state, reason = answer["state"], answer.get("reason") or "?"
    if state == "unreachable":
        yield from _not_asked()
    elif state == "denied":
        yield _BLOCKED, Text("Changes need root or sudo: {reason}", reason=reason)
    elif state == "locked":
        yield _BLOCKED, Text("The server is still busy with another request.")
    elif state != "checked":
        yield _BLOCKED, Text("The server cannot carry out updates: {reason}", reason=reason)
    elif not answer["systemd"]:
        yield _BLOCKED, Text("The server does not use systemd, which updates need.")
    else:
        yield _PASSED, Text("Changes are possible with the stored login.")


# --- the plan and the policies ------------------------------------------------


def _plan(plan: Plan) -> Found:
    if plan.problem:
        yield _BLOCKED, Text("There is no usable plan: {reason}", reason=plan.problem)
    elif plan.action != "update":
        yield _PASSED, Text("The plan changes no packages.")
        return
    elif not plan.changes:
        yield _BLOCKED, Text("The plan contains no changes.")
        return
    if plan.removed:
        names = observe.names(change.name for change in plan.removed)
        yield _WARNING, Text("The update removes packages: {names}", names=names)
    if not plan.problem and not plan.compared:
        yield _UNKNOWN, Text("The effect on vulnerabilities is unknown.")
    if not plan.problem:
        yield _PASSED, Text("The plan has {count} changes.", count=len(plan.changes))


def _lock(rules: HostPolicies | HlidError) -> Found:
    if isinstance(rules, HlidError):
        yield _BLOCKED, Text(rules.template, **_plain(rules.params))
        return
    for lock in rules.locks:
        if lock.until:
            text = Text(
                "The server is locked until {date}: {reason}",
                date=lock.until.isoformat(),
                reason=lock.reason,
            )
        else:
            text = Text("The server is locked: {reason}", reason=lock.reason)
        yield _BLOCKED, text
    for rule in rules.ended:
        yield (
            _WARNING,
            Text(
                "A rule in policies.yaml ended on {date}: {reason}",
                date=rule.until.isoformat(),
                reason=rule.reason,
            ),
        )
    if rules.unknown:
        names = observe.names(rules.unknown)
        yield (
            _WARNING,
            Text("policies.yaml names unknown servers or groups: {names}", names=names),
        )
    yield _PASSED, Text("The server is not locked.")


def _window(rules: HostPolicies | HlidError, now: dt.datetime) -> Found:
    if isinstance(rules, HlidError):
        yield _UNKNOWN, Text("policies.yaml cannot be read.")
    elif not rules.windows:
        yield _PASSED, Text("There is no maintenance window for this server.")
    elif rules.open_at(now):
        yield _PASSED, Text("The maintenance window is open.")
    else:
        names = "; ".join(str(window) for window in rules.windows)
        yield (
            _BLOCKED,
            Text("Changes are only allowed in the maintenance window: {names}", names=names),
        )


def _held(plan: Plan, rules: HostPolicies | HlidError) -> Found:
    if isinstance(rules, HlidError):
        yield _UNKNOWN, Text("policies.yaml cannot be read.")
        return
    # Also true if the package was held only after the plan was made.
    for change in plan.changes:
        if hold := rules.held(change.name):
            yield (
                _BLOCKED,
                Text("{name} is held: {reason}", name=change.name, reason=hold.reason),
            )
    left = [entry.name for entry in plan.skipped if entry.reason in ("held", "excluded")]
    if left:
        yield (
            _WARNING,
            Text("Updates are left out for held packages: {names}", names=observe.names(left)),
        )
    if plan.held:
        names = observe.names(plan.held)
        yield _WARNING, Text("Packages are held on the server itself: {names}", names=names)
    yield _PASSED, Text("The plan changes no held package.")


def _package_data(plan: Plan) -> Found:
    if plan.refresh_problem:
        yield (
            _UNKNOWN,
            Text(
                "The package data could not be refreshed completely: {reason}",
                reason=plan.refresh_problem,
            ),
        )
    else:
        yield _PASSED, Text("The package data was refreshed for this plan.")


# --- the state of the server --------------------------------------------------


def _busy(answer: dict[str, Any]) -> Found:
    if answer["jobs"]:
        yield _BLOCKED, Text("Another update started by Hlidskjalf is still running.")
    elif answer["busy"]:
        yield (
            _BLOCKED,
            Text("The package manager is busy: {names}", names=observe.names(answer["busy"])),
        )
    else:
        yield _PASSED, Text("The package manager is free.")


def _packages(answer: dict[str, Any]) -> Found:
    if answer["jobs"] or answer["busy"]:
        yield _UNKNOWN, Text("This can only be checked while no packages are installed.")
        return
    if answer["broken"]:
        yield (
            _BLOCKED,
            Text(
                "The installed packages are damaged: {reason}",
                reason=observe.short(answer["broken"]),
            ),
        )
    if answer["conflicts"]:
        reason = observe.short(answer["conflicts"])
        yield _WARNING, Text("Installed packages do not fit together: {reason}", reason=reason)
    if answer["unchecked"]:
        reason = observe.short(answer["unchecked"])
        yield _UNKNOWN, Text("Could not be checked: {reason}", reason=reason)
    yield _PASSED, Text("The installed packages are complete.")


def _space(plan: Plan, space: dict[str, dict[str, Any] | None]) -> Found:
    """Paths on the same file system share the space, so needs are added up per device."""
    root = space.get("/")
    if root is None:
        yield _UNKNOWN, Text("The free space is unknown.")
        return
    if plan.download is None or plan.extra is None:
        yield _UNKNOWN, Text("The space that the update needs is unknown.")
    kernel = any(
        change.action == "install" and change.name.startswith(("linux-image-", "kernel"))
        for change in plan.changes
    )
    needs = {
        "/": 0,
        "/usr": max(plan.extra or 0, 0),
        "/var": plan.download or 0,
        "/boot": KERNEL_BYTES if kernel else 0,
    }
    devices: dict[str, dict[str, Any]] = {}
    for path, need in needs.items():
        entry = space.get(path) or root
        known = devices.setdefault(entry["device"], dict(entry, path=path, need=0))
        known["need"] += need
    for entry in devices.values():
        values = {
            "path": entry["path"],
            "free": entry["free"] // MIB,
            "need": -(-entry["need"] // MIB),
        }
        inodes = entry["inodes"]
        if entry["path"] == "/boot" and not kernel:
            continue  # nothing is written there
        if entry["readonly"]:
            yield _BLOCKED, Text("{path} is mounted read-only.", path=entry["path"])
        elif entry["free"] < entry["need"]:
            yield (
                _BLOCKED,
                Text("{path} has {free} MB left, and the update needs {need} MB.", **values),
            )
        elif entry["path"] != "/boot" and entry["free"] - entry["need"] < SPARE_BYTES:
            yield (
                _WARNING,
                Text("{path} gets tight: {free} MB left, {need} MB needed.", **values),
            )
        if inodes is not None and entry["path"] != "/boot" and inodes < SPARE_INODES:
            yield (
                _WARNING,
                Text("{path} only has room for {count} files.", path=entry["path"], count=inodes),
            )
    yield _PASSED, Text("There is enough space for the update.")


def _services(state: State, rating: Any, before: Look | None) -> Found:
    if before is None or before.units is None:
        yield (
            _UNKNOWN,
            Text("The services cannot be listed, so nothing can be compared after the update."),
        )
    system = state.snapshot.services.system_state
    if system in ("initializing", "starting", "stopping", "maintenance"):
        yield (
            _BLOCKED,
            Text("The server is starting, stopping or in rescue mode: {state}", state=system),
        )
    yield from _rated(rating)


def _rated(rating: Any) -> Found:
    """A known problem from before the update does not prevent it, but must be seen."""
    results = {
        Level.RED: _WARNING,
        Level.YELLOW: _WARNING,
        Level.UNKNOWN: _UNKNOWN,
        Level.GREEN: _PASSED,
        Level.NOTHING: _PASSED,
    }
    for reason in rating.reasons:
        yield results[reason.level], reason.text


def _automation(state: State) -> Found:
    block = state.snapshot.update_automation
    if not block.usable:
        yield _UNKNOWN, Text("Could not be checked: {reason}", reason=block.reason or block.status)
    elif block.enabled:
        yield (
            _WARNING,
            Text("The server also installs updates by itself: {name}", name=block.mechanism),
        )
    else:
        yield _PASSED, Text("The server does not install updates by itself.")


# --- kernel modules -----------------------------------------------------------


def _modules(plan: Plan, answers: dict[str, dict[str, Any]]) -> Found:
    for module in plan.modules:
        name, found = module.name, answers[module.name]
        if plan.action == "unblock":
            yield from _unblock(plan, name, found)
            continue
        if found["container"]:
            yield _BLOCKED, Text("The kernel belongs to the host of this container.")
            continue
        if found["builtin"]:
            text = Text("{name} is built into the kernel and cannot be blocked.", name=name)
            yield _BLOCKED, text
            continue
        if found["holders"]:
            text = Text(
                "Other modules need {name} and would be missing after the next restart: {names}",
                name=name,
                names=observe.names(found["holders"]),
            )
            yield _BLOCKED, text
        elif found["needed"]:
            text = Text("The server needs {name} for its disks or its network.", name=name)
            yield _BLOCKED, text
        elif found["used"]:
            text = Text(
                "{name} is in use. The block only takes effect after a restart, until then "
                "the server stays vulnerable.",
                name=name,
            )
            yield _WARNING, text
        if not found["exists"]:
            yield _WARNING, Text("The running kernel has no module {name}.", name=name)
        elif found["blocked"] and not found["own"]:
            yield _WARNING, Text("{name} is blocked already, by another file.", name=name)
        for effect in module.effects:
            yield _WARNING, effect
        yield _PASSED, Text("{name} can be blocked right away.", name=name)


def _unblock(plan: Plan, name: str, found: dict[str, Any]) -> Found:
    if not found["own"]:
        yield _BLOCKED, Text("There is no block of {name} by Hlidskjalf.", name=name)
    if plan.remaining:
        names = observe.names(cve.id for cve in plan.remaining)
        yield (
            _WARNING,
            Text("Without the block the server is vulnerable again: {names}", names=names),
        )
    elif not plan.compared:
        yield _UNKNOWN, Text("It is unknown whether the running kernel is fixed.")
    yield _PASSED, Text("The running kernel is not vulnerable any more.")


# --- helpers ------------------------------------------------------------------


def _plain(params: dict[str, Any]) -> dict[str, str]:
    return {key: str(value) for key, value in params.items()}
