# SPDX-License-Identifier: Apache-2.0
"""Compares a server after an update with the state right before it.

Only what is new counts: a service that had failed before is not held against the
update. What could not be compared is unknown and never passed.
"""

from __future__ import annotations

import datetime as dt
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from hlidskjalf_core.change import forecast, observe
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import FOLLOW_UPS, Check, FollowUp, Look, Plan, Result, Unit
from hlidskjalf_core.collect.service import PACKAGES, State
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.cve.trivy import Trivy
from hlidskjalf_core.rating.rules import evaluate, pending_reboot
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

# Services need a moment, and one that crashes often does so only after a few seconds.
FIRST_SECONDS = 20
AGAIN_SECONDS = 10
SETTLE_SECONDS = 120
BOOT_SETTLE_SECONDS = 300
# So many restarts without being asked to are a loop.
RESTARTS = 2
# Ports above are handed out at random and say nothing about a service.
RANDOM_PORTS = 32768

_PASSED, _WARNING = Result.PASSED, Result.WARNING
_FAILED, _UNKNOWN = Result.FAILED, Result.UNKNOWN
_ORDER = (_FAILED, _UNKNOWN, _WARNING, _PASSED)
_NAMES = (*FOLLOW_UPS, "workaround")
Found = Iterator[tuple[Result, Text]]

# They end by themselves when nobody needs them.
_IDLE = (
    "NetworkManager-dispatcher.service",
    "packagekit.service",
    "fwupd.service",
    "systemd-hostnamed.service",
    "systemd-localed.service",
    "systemd-timedated.service",
    "systemd-fsckd.service",
    "systemd-userdbd.service",
)
# Every start of the system restarts it once, when the real root file system is there.
_AT_BOOT = "systemd-journald.service"
# Compared one by one, or not affected by an update.
_NOT_RATED = {"reachable", "services", "containers", "cves", "reboot", "updates"}
_RANK = {Level.GREEN: 0, Level.NOTHING: 0, Level.UNKNOWN: 1, Level.YELLOW: 2, Level.RED: 3}
# These turn red because of what an update did. Others may do so by coincidence.
_CAUSED = {"disk", "memory"}


def check(
    workspace: Workspace,
    database: Database,
    plan: Plan,
    before: Look | None,
    *,
    rebooted: bool = False,
    cache: Path | None = None,
    credentials: Credentials | None = None,
    cancel: threading.Event | None = None,
) -> FollowUp | None:
    """Look until everything is fine or the time is up. None if it was cancelled."""
    cancel = cancel or threading.Event()
    end = time.monotonic() + (BOOT_SETTLE_SECONDS if rebooted else SETTLE_SECONDS)
    pause = FIRST_SECONDS
    while True:
        if cancel.wait(pause):
            return None
        pause = AGAIN_SECONDS
        answer, state = observe.ask(
            workspace,
            database,
            plan.host,
            plan.manager,
            modules=[module.name for module in plan.modules],
            credentials=credentials,
            cancel=cancel,
        )
        if cancel.is_set():
            return None
        now = dt.datetime.now(dt.UTC)
        after = observe.look(workspace, answer, state, now)
        packages = (database.latest_snapshot(plan.host, PACKAGES) or (None, None))[1]
        found = judge(workspace, plan, before, after, answer, state, packages, now, rebooted)
        starting = after is not None and after.system in ("initializing", "starting")
        if (found.passed and not starting) or time.monotonic() > end:
            break
    if state and state.snapshot.reachable:
        cves = list(_cves(plan, database, state, cache, rebooted))
        found.checks = _sorted({"cves": cves}, found.checks)
    return found


def judge(
    workspace: Workspace,
    plan: Plan,
    before: Look | None,
    after: Look | None,
    answer: dict[str, Any],
    state: State | None,
    packages: dict[str, Any] | None,
    now: dt.datetime,
    rebooted: bool,
) -> FollowUp:
    if state and not state.snapshot.reachable:
        state = None
    both = before is not None and after is not None
    found: dict[str, Any] = {
        "reachable": _reachable(answer),
        "packages": _packages(plan, answer, packages if state else None),
        "reboot": _reboot(state, rebooted),
        "services": _services(before, after) if both else _not_compared(),
        "ports": _ports(before, after) if both else _not_compared(),
        "containers": _containers(before, after) if both else _not_compared(),
        "config_files": _config_files(before, after) if both else _not_compared(),
        "rating": _rating(workspace, plan, before, state, now)
        if before and state
        else _not_compared(),
        "cves": _not_compared(),
    }
    if plan.modules:
        found["workaround"] = _modules(plan, answer, rebooted)
    return FollowUp(
        plan=plan.id, host=plan.host, checked_at=now, rebooted=rebooted, checks=_sorted(found)
    )


def lost(plan: Plan, name: str, reason: Text) -> FollowUp:
    """The restart went wrong, so nothing else can be said."""
    found: dict[str, Any] = {name: _not_compared() for name in FOLLOW_UPS}
    found[name] = iter([(_FAILED, reason)])
    now = dt.datetime.now(dt.UTC)
    return FollowUp(
        plan=plan.id, host=plan.host, checked_at=now, rebooted=True, checks=_sorted(found)
    )


def _sorted(found: dict[str, Iterable], known: Iterable[Check] = ()) -> list[Check]:
    checks = [check for check in known if check.name not in found]
    for name, entries in found.items():
        results = sorted(entries, key=lambda entry: _ORDER.index(entry[0]))
        if results[0][0] is not _PASSED:
            results = [entry for entry in results if entry[0] is not _PASSED]
        checks += [Check(name=name, result=result, text=text) for result, text in results]
    return sorted(checks, key=lambda check: _NAMES.index(check.name))


def _not_compared() -> Found:
    yield _UNKNOWN, Text("This could not be compared with the state before the update.")


def _reachable(answer: dict[str, Any]) -> Found:
    if answer["state"] == "checked":
        yield _PASSED, Text("The server answers.")
    else:
        reason = answer.get("reason") or answer["state"]
        yield _FAILED, Text("The server does not answer: {reason}", reason=reason)


def _packages(plan: Plan, answer: dict[str, Any], listed: dict[str, Any] | None) -> Found:
    if answer["state"] != "checked":
        yield from _not_compared()
        return
    if answer["broken"]:
        reason = observe.short(answer["broken"])
        yield _FAILED, Text("The installed packages are damaged: {reason}", reason=reason)
    if answer["conflicts"]:
        reason = observe.short(answer["conflicts"])
        yield _WARNING, Text("Installed packages do not fit together: {reason}", reason=reason)
    if answer["busy"] or answer["unchecked"]:
        reason = observe.short(answer["unchecked"]) or observe.names(answer["busy"])
        yield _UNKNOWN, Text("Could not be checked: {reason}", reason=reason)
    if listed is None:
        yield _UNKNOWN, Text("The package list is missing.")
    elif wrong := forecast.missing(listed, plan.changes):
        yield (
            _FAILED,
            Text("These packages are not as planned: {names}", names=observe.names(wrong)),
        )
    yield _PASSED, Text("All packages are as planned: {count}", count=len(plan.changes))


def _reboot(state: State | None, rebooted: bool) -> Found:
    if state is None:
        yield from _not_compared()
        return
    needed, text = pending_reboot(state.snapshot.reboot)
    if needed is None:
        yield _UNKNOWN if rebooted else _WARNING, text
    elif needed:
        # After a reboot this means that the old kernel was started again.
        yield _FAILED if rebooted else _WARNING, text
    elif rebooted:
        kernel = state.snapshot.reboot.running_kernel or state.snapshot.identity.kernel.release
        yield _PASSED, Text("The server was restarted and runs kernel {name}.", name=kernel)
    else:
        yield _PASSED, text


# --- services, ports and containers -------------------------------------------


def _services(before: Look, after: Look) -> Found:
    if before.units is None or after.units is None:
        yield _UNKNOWN, Text("The services could not be listed.")
        return
    broken, stopped, idle, restarted, intended = [], [], [], [], []
    for name, unit in after.units.items():
        known = before.units.get(name)
        if unit.broken and not (known and known.broken):
            broken.append(name)
        elif unit.restarts > (known.restarts if known and after.boot == before.boot else 0):
            # The counter starts at 0 again when the service is restarted on purpose.
            if unit.restarts >= RESTARTS:
                broken.append(name)
            elif name != _AT_BOOT:
                restarted.append(name)
    for name, unit in before.units.items():
        if unit.broken or name in after.units or _woken_up(unit, after.units):
            continue
        if name in _IDLE:
            continue
        if _may_end(name, unit):
            intended.append(name)
        elif unit.file in ("static", "transient", ""):
            idle.append(name)
        else:
            stopped.append(name)
    if broken:
        text = Text(
            "Failed or constantly restarting since the update: {names}",
            names=observe.names(broken),
        )
        yield _FAILED, text
    if stopped:
        yield (
            _FAILED,
            Text("No longer running since the update: {names}", names=observe.names(stopped)),
        )
    if restarted:
        names = observe.names(restarted)
        yield _WARNING, Text("Restarted by themselves since the update: {names}", names=names)
    if intended:
        names = observe.names(intended)
        yield _WARNING, Text("No longer active, which can be intended: {names}", names=names)
    if idle:
        names = observe.names(idle)
        yield (
            _WARNING,
            Text("Not running at the moment, only started when needed: {names}", names=names),
        )
    yield _PASSED, Text("All services that ran before are running.")


def _may_end(name: str, unit: Unit) -> bool:
    """Timers can switch themselves off, as the one of apt-listchanges does after its work.

    Sockets made by a generator depend on what it finds at each start, for example
    sshd-vsock.socket. Services of that kind come from /etc/init.d and have to run.
    """
    return name.endswith(".timer") or (unit.file == "generated" and name.endswith(".socket"))


def _woken_up(unit: Unit, units: dict[str, Unit]) -> bool:
    """A socket or timer that is still there starts the service when it is needed."""
    return any(name in units and not units[name].broken for name in unit.triggers)


def _ports(before: Look, after: Look) -> Found:
    if before.ports is None or after.ports is None:
        yield _UNKNOWN, Text("The open ports could not be listed.")
        return
    old = [p for p in before.ports if int(p.split(" ")[1]) < RANDOM_PORTS]
    new = [p for p in after.ports if int(p.split(" ")[1]) < RANDOM_PORTS]
    closed = [port for port in old if port not in new]
    opened = [port for port in new if port not in old]
    if not (before.ports_complete and after.ports_complete):
        yield _UNKNOWN, Text("Not all open ports were listed.")
        opened = []
        closed = [] if not after.ports_complete else closed
    # Clients open UDP ports as well, so a missing one is no proof.
    if lost := [port for port in closed if port.startswith("tcp")]:
        yield _FAILED, Text("Closed since the update: {names}", names=observe.names(lost))
    if other := [port for port in closed if not port.startswith("tcp")]:
        yield _WARNING, Text("Closed since the update: {names}", names=observe.names(other))
    if opened:
        yield _WARNING, Text("Open since the update: {names}", names=observe.names(opened))
    yield _PASSED, Text("The same ports are open.")


def _containers(before: Look, after: Look) -> Found:
    if before.containers is None or after.containers is None:
        yield _UNKNOWN, Text("The containers could not be listed.")
        return
    if not before.containers and before.containers_complete:
        yield _PASSED, Text("There are no containers.")
        return
    if not before.containers_complete or not after.containers_complete:
        yield _UNKNOWN, Text("Not all containers were listed.")
    stopped, sick, gone = [], [], []
    for name, old in before.containers.items():
        if old.state != "running":
            continue
        new = after.containers.get(name)
        if new is None:
            # Without a restart policy it may have been one that removes itself.
            target = stopped if old.policy not in ("", "no") else gone
            if after.containers_complete:
                target.append(name)
        elif new.state != "running":
            stopped.append(name)
        elif new.health == "unhealthy" and old.health != "unhealthy":
            sick.append(name)
        elif new.health == "starting" and old.health == "healthy":
            yield _UNKNOWN, Text("{name} has not finished starting.", name=name)
    if stopped:
        names = observe.names(stopped)
        yield _FAILED, Text("Containers that no longer run: {names}", names=names)
    if sick:
        yield _FAILED, Text("Containers that are unhealthy now: {names}", names=observe.names(sick))
    if gone:
        yield _WARNING, Text("Containers that no longer exist: {names}", names=observe.names(gone))
    yield _PASSED, Text("All containers that ran before are running.")


# --- everything else ----------------------------------------------------------


def _config_files(before: Look, after: Look) -> Found:
    if before.config_files is None or after.config_files is None:
        yield _UNKNOWN, Text("The configuration files could not be compared.")
        return
    new = [p for p, at in after.config_files.items() if before.config_files.get(p) != at]
    # rpm moves the own file away, dpkg and ucf keep a copy of the old one.
    moved = [path for path in new if path.endswith((".rpmsave", ".dpkg-old", ".ucf-old"))]
    if moved:
        names = observe.names(sorted(moved))
        yield _WARNING, Text("Own configuration files were replaced, copies: {names}", names=names)
    if rest := sorted(set(new) - set(moved)):
        names = observe.names(rest)
        yield (
            _WARNING,
            Text(
                "Own configuration files were kept, new versions are next to them: {names}",
                names=names,
            ),
        )
    yield _PASSED, Text("No configuration file needs attention.")


def _rating(
    workspace: Workspace, plan: Plan, before: Look, state: State, now: dt.datetime
) -> Found:
    for rating in evaluate(state, None, workspace.config.thresholds, now):
        old = before.levels.get(rating.rule)
        if plan.modules and rating.rule == "workarounds":
            continue  # it is what the plan was about
        if rating.rule in _NOT_RATED or old is None or _RANK[rating.level] <= _RANK[old]:
            continue
        bad = rating.level is Level.RED and rating.rule in _CAUSED
        for reason in rating.reasons:
            if reason.level is rating.level:
                yield _FAILED if bad else _WARNING, reason.text
    yield _PASSED, Text("The rating of the server did not get worse.")


def _modules(plan: Plan, answer: dict[str, Any], rebooted: bool) -> Found:
    if answer["state"] != "checked":
        yield from _not_compared()
        return
    for module in plan.modules:
        name, found = module.name, answer["modules"][module.name]
        if plan.action == "unblock":
            if found["own"]:
                yield _FAILED, Text("The block of {name} is still there.", name=name)
            elif found["blocked"]:
                yield _WARNING, Text("{name} is still blocked by another file.", name=name)
            else:
                yield _PASSED, Text("The block of {name} is removed.", name=name)
        elif not found["blocked"]:
            yield _FAILED, Text("{name} is not blocked.", name=name)
        elif found["loaded"]:
            text = Text("{name} is blocked, but still loaded until the next restart.", name=name)
            if rebooted:
                text = Text("{name} was loaded in spite of the block.", name=name)
            yield _FAILED if rebooted else _WARNING, text
        else:
            yield _PASSED, Text("{name} is blocked and not loaded.", name=name)


def compare(plan: Plan, database: Database, state: State, cache: Path) -> Plan | None:
    """The vulnerabilities that the server has now, or None if they are unknown."""
    current = plan.model_copy(
        update={
            "changes": [],
            "scope": "all",
            "gaps": [],
            "fixed": [],
            "after_reboot": [],
            "remaining": [],
            "compared": False,
        }
    )
    plans.compare(current, database, state.snapshot, Trivy(cache / "trivy"), cache)
    return current if current.compared else None


def _cves(
    plan: Plan, database: Database, state: State, cache: Path | None, rebooted: bool
) -> Found:
    if plan.modules:
        yield _PASSED, Text("The plan changes no packages.")
        return
    current = compare(plan, database, state, cache) if cache and plan.compared else None
    if current is None:
        yield _UNKNOWN, Text("The effect on vulnerabilities is unknown.")
        return
    still = {(cve.id, cve.package) for cve in [*current.remaining, *current.after_reboot]}
    expected = [*plan.fixed, *(plan.after_reboot if rebooted else ())]
    wrong = [cve.id for cve in expected if (cve.id, cve.package) in still]
    if wrong:
        names = observe.names(dict.fromkeys(wrong))
        yield (
            _WARNING,
            Text("Still open, although the update should fix them: {names}", names=names),
        )
    count = len({cve.id for cve in expected})
    yield _PASSED, Text("Vulnerabilities fixed as planned: {count}", count=count)
