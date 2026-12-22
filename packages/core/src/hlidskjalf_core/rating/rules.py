# SPDX-License-Identifier: Apache-2.0
"""One function per rule. Each yields everything it found, the worst decides.

A rule never treats missing data as good news: what could not be checked is
yielded as unknown, and unknown outranks green.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field

from hlidskjalf_core.collect.models import (
    Block,
    CappedList,
    Container,
    HostSnapshot,
    LifecycleStatus,
    ProbeMode,
    ProbeStatus,
    RebootBlock,
)
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve import workarounds
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.rating.thresholds import ORDER, Level, Limit, LowerLimit, Thresholds
from hlidskjalf_core.text import Text

# The server exists, but our own access is the problem. That says nothing about its health.
_OUR_PROBLEM = {
    "ssh_auth",
    "ssh_host_key",
    "sudo",
    "dns",
    "not_run",
    "schema_unsupported",
    "unknown",
}
_RESTART_WINDOW = dt.timedelta(hours=1)
_ALWAYS_RUNNING = {"always", "unless-stopped"}


@dataclass(frozen=True)
class Reason:
    level: Level
    text: Text
    # The threshold that decided, None if there is none.
    limit: float | None = None
    # The level starts below the limit instead of at it.
    below: bool = False


@dataclass(frozen=True)
class Rating:
    rule: str
    level: Level
    # The worst first. If nothing is wrong, what was checked.
    reasons: tuple[Reason, ...] = ()


@dataclass(frozen=True)
class Context:
    snapshot: HostSnapshot
    report: Report | None
    limits: Thresholds
    collected_at: dt.datetime
    now: dt.datetime
    # Kernel modules that this app has blocked, with the vulnerabilities.
    blocks: Mapping[str, list[str]] = field(default_factory=dict)


Found = Iterator[Reason]
RULES: dict[str, Callable[[Context], Found]] = {}
# These rate something else than the last answer of the server.
_INDEPENDENT = {"reachable", "cves"}


def rule(name: str) -> Callable[[Callable[[Context], Found]], Callable[[Context], Found]]:
    def register(function: Callable[[Context], Found]) -> Callable[[Context], Found]:
        RULES[name] = function
        return function

    return register


def evaluate(
    state: State | None, report: Report | None, limits: Thresholds, now: dt.datetime
) -> list[Rating]:
    """Rate one server by all rules."""
    if state is None:
        never = Reason(Level.UNKNOWN, Text("The server was not queried yet."))
        return [Rating(name, Level.UNKNOWN, (never,)) for name in RULES]
    context = Context(state.snapshot, report, limits, state.collected_at, now, state.blocks)
    return [_rating(name, list(_apply(name, context))) for name in RULES]


def overall(ratings: Iterable[Rating]) -> Level:
    levels = {rating.level for rating in ratings}
    return next((level for level in ORDER if level in levels), Level.UNKNOWN)


def _apply(name: str, c: Context) -> Found:
    if name not in _INDEPENDENT and not c.snapshot.reachable:
        yield Reason(Level.UNKNOWN, Text("There is no current data."))
        return
    yield from RULES[name](c)
    if name != "cves":
        age = _hours(c.now - c.collected_at)
        if age > c.limits.data_hours:
            text = Text("The data is {hours} hours old.", hours=int(age))
            yield Reason(Level.UNKNOWN, text, c.limits.data_hours)


def _rating(name: str, found: list[Reason]) -> Rating:
    ordered = sorted(found, key=lambda reason: ORDER.index(reason.level))
    level = ordered[0].level if ordered else Level.UNKNOWN
    if level not in (Level.GREEN, Level.NOTHING):
        ordered = [r for r in ordered if r.level not in (Level.GREEN, Level.NOTHING)]
    return Rating(name, level, tuple(ordered))


# --- helpers ------------------------------------------------------------------


def _by(limit: Limit, value: float, text: Text) -> Reason:
    level, decisive = limit.rate(value)
    return Reason(level, text, decisive, isinstance(limit, LowerLimit))


def _unknown(template: Text) -> Reason:
    return Reason(Level.UNKNOWN, template)


def _incomplete(block: Block, *lists: CappedList) -> Found:
    """What is missing although the block has data."""
    if block.status is ProbeStatus.DEGRADED or block.missing_privilege:
        reason = block.reason or block.missing_privilege
        yield _unknown(Text("Not everything could be checked: {reason}", reason=reason))
    for entries in lists:
        if entries.total > len(entries.items):
            seen, total = len(entries.items), entries.total
            yield _unknown(Text("Only {seen} of {total} were checked.", seen=seen, total=total))


def _unusable(block: Block) -> Reason:
    reason = block.reason or block.status.value
    return _unknown(Text("Could not be checked: {reason}", reason=reason))


def _hours(age: dt.timedelta) -> float:
    return age.total_seconds() / 3600


def _names(names: Iterable[str]) -> str:
    listed = list(names)
    return ", ".join(listed[:5]) + (", …" if len(listed) > 5 else "")


# --- the server itself --------------------------------------------------------


@rule("reachable")
def _reachable(c: Context) -> Found:
    s = c.snapshot
    if s.reachable and s.probe_mode is ProbeMode.IDENTITY_ONLY:
        yield Reason(Level.YELLOW, Text("Only basic data: there is no usable Python."))
    elif s.reachable:
        yield Reason(Level.GREEN, Text("The server answers."))
    elif s.error_kind in _OUR_PROBLEM:
        yield _unknown(Text("The server cannot be queried: {reason}", reason=s.unreachable_reason))
    elif s.error_kind.startswith("probe_") or s.error_kind in ("output_invalid",):
        yield Reason(
            Level.YELLOW,
            Text("The query failed on the server: {reason}", reason=s.unreachable_reason),
        )
    else:
        yield Reason(
            Level.RED, Text("The server does not answer: {reason}", reason=s.unreachable_reason)
        )


@rule("disk")
def _disk(c: Context) -> Found:
    block = c.snapshot.filesystems
    if not block.usable:
        yield _unusable(block)
        return
    fullest: Reason | None = None
    highest = -1
    for entry in block.items.items:
        if entry.readonly:
            # Cannot fill up any more. A disk with errors also ends up like this.
            if entry.fstype in ("ext3", "ext4", "xfs", "btrfs"):
                text = Text("{mount} is mounted read-only.", mount=entry.mount)
                yield Reason(Level.YELLOW, text)
            continue
        if entry.use_percent is None:
            yield _unknown(Text("The size of {mount} is unknown.", mount=entry.mount))
        for percent, text in (
            (entry.use_percent, Text("{mount} is {percent} % full.")),
            (entry.inodes_percent, Text("{mount} has used {percent} % of its inodes.")),
        ):
            if percent is None:
                continue
            text.params.update(mount=entry.mount, percent=percent)
            reason = _by(c.limits.disk_percent, percent, text)
            if reason.level is not Level.GREEN:
                yield reason
            elif percent > highest:
                fullest, highest = reason, percent
    if fullest:
        yield fullest
    elif not block.items.items:
        yield _unknown(Text("No file systems were found."))
    yield from _incomplete(block, block.items)


@rule("memory")
def _memory(c: Context) -> Found:
    block = c.snapshot.memory
    if not block.usable or block.used_percent is None:
        yield _unusable(block)
        return
    text = Text("{percent} % of the memory is in use.", percent=block.used_percent)
    yield _by(c.limits.memory_percent, block.used_percent, text)
    yield from _incomplete(block)


@rule("load")
def _load(c: Context) -> Found:
    block = c.snapshot.load
    if not block.usable:
        yield _unusable(block)
        return
    load = round(block.load15 / max(block.cpu_count, 1), 2)
    yield _by(
        c.limits.load_per_cpu,
        load,
        Text("The load per processor is {load} on average over 15 minutes.", load=load),
    )
    yield from _incomplete(block)


@rule("services")
def _services(c: Context) -> Found:
    block = c.snapshot.services
    if not block.usable:
        yield _unusable(block)
        return
    looping = [unit.name for unit in block.restart_loops.items]
    failed = [unit.name for unit in block.failed_units.items if unit.name not in looping]
    count = block.failed_units.total + block.restart_loops.total
    count -= len(block.failed_units.items) - len(failed)  # those in both lists
    if count:
        text = Text(
            "Failed or constantly restarting services: {count} ({names})",
            count=count,
            names=_names(failed + looping),
        )
    else:
        text = Text("No service failed.")
    yield _by(c.limits.failed_services, count, text)
    yield from _incomplete(block)


def pending_reboot(block: RebootBlock) -> tuple[bool | None, Text]:
    """Whether the server needs a reboot, None if that is unknown, and why."""
    if not block.usable:
        return None, _unusable(block).text
    running, newest = (
        value.removesuffix(".x86_64").removesuffix(".aarch64")
        for value in (block.running_kernel, block.newest_installed_kernel)
    )
    # Debian only creates its marker file with some packages installed, so the
    # kernels are compared as well.
    if newest and running and newest != running:
        return True, Text(
            "Kernel {newest} is installed, but {running} is running.",
            newest=newest,
            running=running,
        )
    if block.required and block.pending_packages.items:
        names = _names(block.pending_packages.items)
        return True, Text("Updates need a reboot: {names}", names=names)
    if block.required:
        return True, Text("Updates need a reboot.")
    if block.required is None:
        return None, Text("It is unknown whether a reboot is needed.")
    return False, Text("No reboot is needed.")


@rule("reboot")
def _reboot(c: Context) -> Found:
    block = c.snapshot.reboot
    if not block.usable:
        yield _unusable(block)
        return
    needed, text = pending_reboot(block)
    if needed is None:
        yield _unknown(text)
        return
    if not needed:
        yield Reason(Level.GREEN, text)
        yield from _incomplete(block)
        return
    yield _by(c.limits.reboot_days, c.snapshot.identity.uptime_seconds / 86400, text)


@rule("support")
def _support(c: Context) -> Found:
    block = c.snapshot.identity
    life = block.lifecycle
    if not block.usable or life.eol_date is None:
        yield _unknown(Text("The end of support of this system is unknown."))
        return
    system, date = c.snapshot.display_os, life.eol_date.isoformat()
    days = (life.eol_date - c.now.date()).days
    if days < 0:
        text = Text("Support for {system} ended on {date}.", system=system, date=date)
    else:
        text = Text("{system} is supported until {date}.", system=system, date=date)
    yield _by(c.limits.support_days, days, text)
    if life.status is LifecycleStatus.STALE:
        yield _unknown(Text("The list of support dates is outdated. Please update Hlidskjalf."))


@rule("backup")
def _backup(c: Context) -> Found:
    block = c.snapshot.backup
    if not block.usable:
        if block.status is ProbeStatus.UNSUPPORTED:
            yield _unknown(
                Text("No backup is known. Its location belongs in the variable hlid_backup_paths.")
            )
        else:
            yield _unusable(block)
        return
    for path in block.paths:
        if not path.exists:
            yield Reason(Level.RED, Text("The backup folder {path} is missing.", path=path.path))
        elif not path.readable:
            continue  # reported below
        elif path.newest_at is None:
            yield Reason(Level.RED, Text("There is no backup in {path}.", path=path.path))
        else:
            if path.newest_bytes == 0:
                yield Reason(
                    Level.RED, Text("The newest backup in {path} is empty.", path=path.path)
                )
            reason = _aged(c, path.newest_at, path.path)
            if path.truncated and reason.level is not Level.GREEN:
                # There may be newer files among those that were not looked at.
                yield _unknown(Text("{path} has too many files to check.", path=path.path))
            else:
                yield reason
    used = False
    for timer in block.timers:
        if not timer.active and timer.last_run_at is None:
            continue  # installed, but never set up
        used = True
        if timer.last_result not in (None, "", "success"):
            yield Reason(
                Level.RED,
                Text("{name} failed: {reason}", name=timer.name, reason=timer.last_result),
            )
        elif timer.last_run_at is None:
            yield _unknown(Text("{name} has not run since the last start.", name=timer.name))
        else:
            yield _aged(c, timer.last_run_at, timer.name)
    if not used and not block.paths:
        yield _unknown(
            Text("No backup is known. Its location belongs in the variable hlid_backup_paths.")
        )
    yield from _incomplete(block)


def _aged(c: Context, moment: dt.datetime, name: str) -> Reason:
    age = _hours(c.now - moment)
    text = Text("The newest backup of {name} is {hours} hours old.", name=name, hours=int(age))
    return _by(c.limits.backup_hours, age, text)


@rule("certificates")
def _certificates(c: Context) -> Found:
    block = c.snapshot.certs
    if not block.usable:
        yield _unusable(block)
        return
    earliest: Reason | None = None
    least = float("inf")
    for entry in block.items.items:
        name = entry.path
        if entry.not_after is None:
            yield _unknown(Text("The expiry of {name} is unknown.", name=name))
            continue
        days = (entry.not_after - c.now).total_seconds() / 86400
        date = entry.not_after.date().isoformat()
        if days < 0:
            text = Text("{name} expired on {date}.", name=name, date=date)
        else:
            text = Text("{name} is valid until {date}.", name=name, date=date)
        reason = _by(c.limits.certificate_days, days, text)
        if reason.level is not Level.GREEN:
            yield reason
        elif days < least:
            earliest, least = reason, days
    if earliest:
        yield earliest
    elif not block.items.items:
        roots = ", ".join(block.searched_roots)
        yield Reason(Level.NOTHING, Text("There are no certificates in {names}.", names=roots))
    yield from _incomplete(block, block.items)


@rule("containers")
def _containers(c: Context) -> Found:
    block = c.snapshot.containers
    if not block.usable:
        if block.status is ProbeStatus.UNSUPPORTED and not block.missing_privilege:
            yield Reason(Level.NOTHING, Text("No container engine is in use."))
        else:
            yield _unusable(block)
        return
    for entry in block.containers.items:
        yield from _container(c, entry)
    if block.containers.items:
        text = Text("All containers are fine: {count}", count=block.containers.total)
        yield Reason(Level.GREEN, text)
    else:
        yield Reason(Level.NOTHING, Text("There are no containers."))
    yield from _incomplete(block, block.containers)


def _container(c: Context, entry: Container) -> Found:
    name = entry.name
    if entry.state == "restarting":
        yield Reason(Level.RED, Text("{name} keeps restarting.", name=name))
    elif entry.state == "dead":
        yield Reason(Level.RED, Text("{name} is dead.", name=name))
    elif entry.state in ("exited", "stopped"):
        # A finished job with exit code 0 is what it should be.
        if entry.exit_code:
            text = Text("{name} stopped with code {code}.", name=name, code=entry.exit_code)
            yield Reason(Level.YELLOW, text)
        elif entry.restart_policy in _ALWAYS_RUNNING:
            yield Reason(Level.YELLOW, Text("{name} is stopped.", name=name))
    elif entry.state != "running":
        text = Text("{name} is not running: {state}", name=name, state=entry.state or "?")
        yield Reason(Level.YELLOW, text)
    elif entry.health == "unhealthy":
        yield Reason(Level.RED, Text("{name} is unhealthy.", name=name))
    elif entry.restarts and _started_recently(c, entry):
        # Between two crashes a container is "running", too.
        text = Text("Restarts of {name}: {count}", name=name, count=entry.restarts)
        yield _by(c.limits.container_restarts, entry.restarts, text)


def _started_recently(c: Context, entry: Container) -> bool:
    # Docker writes 2026-12-21T12:10:17.26Z, Podman 2026-12-21 13:10:17.26 +0100 CET.
    parts = re.match(
        r"(\S{10})[T ](\d\d:\d\d:\d\d)[.\d]*\s*(Z|[+-]\d\d:?\d\d)", entry.started_at or ""
    )
    if not parts:
        return True
    started = dt.datetime.fromisoformat("{}T{}{}".format(*parts.groups()))
    return c.collected_at - started < _RESTART_WINDOW


# --- security -----------------------------------------------------------------


@rule("updates")
def _updates(c: Context) -> Found:
    block = c.snapshot.packages
    if not block.usable:
        yield _unusable(block)
        return
    count = block.updates.security
    if count:
        text = Text("Pending security updates: {count}.", count=count)
        if block.last_update_at:
            days = (c.now - block.last_update_at).total_seconds() / 86400
            text = Text(
                "Pending security updates: {count}, last update {days} days ago.",
                count=count,
                days=int(days),
            )
            yield _by(c.limits.update_days, days, text)
        else:
            yield Reason(Level.YELLOW, text)
    else:
        text = Text("No pending security updates, others: {count}.", count=block.updates.regular)
        yield Reason(Level.GREEN, text)
    age = block.metadata_age_hours
    if age is None:
        yield _unknown(Text("The age of the package data on the server is unknown."))
    else:
        age += _hours(c.now - c.collected_at)
        if age > c.limits.package_data_hours:
            text = Text("The package data on the server is {hours} hours old.", hours=int(age))
            yield Reason(Level.UNKNOWN, text, c.limits.package_data_hours)
    yield from _incomplete(block)


@rule("workarounds")
def _workarounds(c: Context) -> Found:
    block = c.snapshot.modules
    if not block.usable:
        # Without a kernel of its own a server has no modules to block.
        nothing = block.status is ProbeStatus.UNSUPPORTED and not c.blocks
        text = Text("There is no workaround on this server.")
        yield Reason(Level.NOTHING, text) if nothing else _unusable(block)
        return
    active = workarounds.blocks(c.snapshot)
    ids = c.report.ids if c.report else {}
    present = {finding.id for finding in c.report.findings} if c.report else set()
    # Without it nobody knows whether the kernel is fixed, for example on Fedora.
    certain = c.report is not None and c.report.kernel_known
    for name, module in active.items():
        cves = workarounds.cves_of(module)
        if not (module.own or workarounds.listed(module) or cves & present):
            continue  # made by the distribution, which also takes care of it
        names = _names(sorted(cves))
        if certain and not cves & present:
            text = Text(
                "{name} is blocked because of {names}, which is not reported any more. "
                "The block may not be needed any longer.",
                name=name,
                names=names,
            )
            yield Reason(Level.YELLOW, text)
        elif module.loaded:
            text = Text(
                "{name} is blocked because of {names}, but still loaded. "
                "Until a restart this has no effect.",
                name=name,
                names=names,
            )
            yield Reason(Level.RED, text)
        elif c.report and cves & ids["fixable"]:
            text = Text(
                "{name} is blocked because of {names}. There is an update now.",
                name=name,
                names=names,
            )
            yield Reason(Level.YELLOW, text)
        elif c.report and not certain:
            text = Text(
                "{name} is blocked because of {names}. Whether the kernel is fixed is unknown.",
                name=name,
                names=names,
            )
            yield Reason(Level.YELLOW, text)
        else:
            text = Text(
                "{name} is blocked because of {names}, waiting for an update.",
                name=name,
                names=names,
            )
            yield Reason(Level.YELLOW, text)
    for name, cves in c.blocks.items():
        if name in active or (certain and not present.intersection(cves)):
            continue
        text = Text(
            "The block of {name} because of {names} is gone.", name=name, names=_names(cves)
        )
        yield Reason(Level.RED, text)
    yield Reason(Level.GREEN, Text("There is no workaround on this server."))
    yield from _incomplete(block, block.blocked)


@rule("cves")
def _cves(c: Context) -> Found:
    complete = bool(c.report and c.report.packages_at)
    yield from cve_reasons(c.report, c.limits, c.now, complete=complete)


def cve_reasons(
    report: Report | None, limits: Thresholds, now: dt.datetime, *, complete: bool
) -> Found:
    """For servers and clusters. Only `complete` reports can be good."""
    if report is None:
        yield _unknown(Text("Vulnerabilities were not checked yet."))
        return
    # What a blocked module prevents is the subject of the rule for workarounds.
    ids = {key: found - report.ids["mitigated"] for key, found in report.ids.items()}
    exploited = sorted(ids["exploited"])
    for limit, found, text in (
        (limits.exploited_cves, exploited, Text("Exploited CVEs: {count} ({names})")),
        (
            limits.critical_cves_fixable,
            ids["CRITICAL"] & ids["fixable"],
            Text("Critical CVEs with an available fix: {count}."),
        ),
        (
            limits.critical_cves_unfixed,
            ids["CRITICAL"] - ids["fixable"],
            Text("Critical CVEs without an update: {count}."),
        ),
        (
            limits.high_cves_fixable,
            ids["HIGH"] & ids["fixable"],
            Text("High CVEs with an available fix: {count}."),
        ),
    ):
        if found:
            text.params["count"] = len(found)
            if found is exploited:
                text.params["names"] = _names(found)
            yield _by(limit, len(found), text)
    # Hints from another distribution are to be verified by a person.
    if urgent := len(ids["urgent_hint"]):
        yield _unknown(
            Text("Urgent CVEs according to Red Hat, to be verified: {count}.", count=urgent)
        )
    if complete:
        yield Reason(Level.GREEN, Text("No urgent CVEs."))
    if report.gaps:
        yield _unknown(Text("Points that could not be checked: {count}.", count=len(report.gaps)))
    if report.database_at:
        days = (now - report.database_at).total_seconds() / 86400
        if days > limits.cve_data_days:
            yield Reason(
                Level.UNKNOWN,
                Text("The vulnerability data is {days} days old.", days=int(days)),
                limits.cve_data_days,
            )
