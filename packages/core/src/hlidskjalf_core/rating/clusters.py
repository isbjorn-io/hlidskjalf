# SPDX-License-Identifier: Apache-2.0
"""The rules for clusters. As for servers, what could not be read is never good news."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from hlidskjalf_core.cluster import health, owners
from hlidskjalf_core.cluster.models import App, ClusterSnapshot, PodProblem
from hlidskjalf_core.cluster.service import State
from hlidskjalf_core.collect import lifecycle
from hlidskjalf_core.collect.models import Lifecycle, LifecycleStatus, OsInfo
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.rating.rules import (
    Rating,
    Reason,
    _by,
    _hours,
    _names,
    _rating,
    _unknown,
    cve_reasons,
)
from hlidskjalf_core.rating.thresholds import Level, Thresholds
from hlidskjalf_core.text import Text

# The cluster exists, but our own access is the problem. That says nothing about its health.
_OUR_PROBLEM = {
    "program",
    "kubeconfig",
    "untrusted",
    "login",
    "unauthorized",
    "forbidden",
    "other",
    "answer",
    "unknown",
}
# Starting and moving takes a moment. Until then it is not a problem.
GRACE = dt.timedelta(minutes=5)
STUCK = dt.timedelta(hours=1)
SUPPORT_TABLE = Path(health.__file__).with_name("eol.yaml")


@dataclass(frozen=True)
class Context:
    snapshot: ClusterSnapshot
    limits: Thresholds
    collected_at: dt.datetime
    now: dt.datetime
    report: Report | None = None

    def lasts(self, since: dt.datetime | None, period: dt.timedelta) -> bool:
        return since is None or self.collected_at - since >= period


Found = Iterator[Reason]
RULES: dict[str, Callable[[Context], Found]] = {}


def rule(name: str) -> Callable[[Callable[[Context], Found]], Callable[[Context], Found]]:
    def register(function: Callable[[Context], Found]) -> Callable[[Context], Found]:
        RULES[name] = function
        return function

    return register


def evaluate(
    state: State | None, limits: Thresholds, now: dt.datetime, report: Report | None = None
) -> list[Rating]:
    """Rate one cluster by all rules. `report` holds the vulnerabilities of its images."""
    if state is None:
        never = Reason(Level.UNKNOWN, Text("The cluster was not queried yet."))
        return [Rating(name, Level.UNKNOWN, (never,)) for name in RULES]
    context = Context(state.snapshot, limits, state.collected_at, now, report)
    return [_rating(name, list(_apply(name, context))) for name in RULES]


def _apply(name: str, c: Context) -> Found:
    if name == "cves":
        # From the latest answer, even if the cluster is silent now.
        yield from cve_reasons(c.report, c.limits, c.now, complete=True)
        return
    if name != "reachable" and not c.snapshot.reachable:
        yield _unknown(Text("There is no current data."))
        return
    yield from RULES[name](c)
    for reason in c.snapshot.missing.get(name, ()):
        yield _unknown(reason)
    age = _hours(c.now - c.collected_at)
    if age > c.limits.data_hours:
        text = Text("The data is {hours} hours old.", hours=int(age))
        yield Reason(Level.UNKNOWN, text, c.limits.data_hours)


def _listed(level: Level, text: Text, names: list[str], **more: str) -> Found:
    if names:
        yield Reason(level, Text(text.template, count=len(names), names=_names(names), **more))


@rule("reachable")
def _reachable(c: Context) -> Found:
    s = c.snapshot
    if s.reachable:
        yield Reason(Level.GREEN, Text("The cluster answers."))
        for doubt in s.doubts:
            yield _unknown(doubt)
    elif s.error_kind in _OUR_PROBLEM or (
        # Only an expired one is a problem of the cluster and not of our kubeconfig.
        s.error_kind == "certificate" and "expired" not in str(s.error)
    ):
        yield _unknown(s.error)
    else:
        yield Reason(Level.RED, s.error)


@rule("nodes")
def _nodes(c: Context) -> Found:
    nodes = c.snapshot.nodes
    down = [node.name for node in nodes if not node.ready]
    yield from _listed(Level.RED, Text("Nodes that are not ready: {count} ({names})"), down)
    for node in nodes:
        if node.pressure:
            text = Text(
                "{name} reports a problem: {reason}",
                name=node.name,
                reason=", ".join(node.pressure),
            )
            yield Reason(Level.YELLOW, text)
    cordoned = [node.name for node in nodes if node.cordoned]
    yield from _listed(
        Level.YELLOW, Text("Nodes that take no new pods (cordon): {count} ({names})"), cordoned
    )
    if nodes:
        yield Reason(Level.GREEN, Text("All nodes are ready: {count}", count=len(nodes)))
    elif "nodes" not in c.snapshot.missing:
        yield _unknown(Text("The cluster has no nodes."))


@rule("workloads")
def _workloads(c: Context) -> Found:
    s = c.snapshot
    for down, level, text in (
        (True, Level.RED, Text("Applications without a running pod: {count} ({names})")),
        (False, Level.YELLOW, Text("Applications with too few pods: {count} ({names})")),
    ):
        names = [
            f"{each.name} {each.available}/{each.wanted}"
            for each in s.short
            if (each.available == 0) is down
        ]
        yield from _listed(level, text, names)
    if s.workloads:
        text = Text("All applications have enough pods: {count}", count=s.workloads)
        yield Reason(Level.GREEN, text)
    elif "workloads" not in s.missing:
        yield Reason(Level.NOTHING, Text("There are no applications."))


_PODS = (
    ("crash", Level.RED, None, Text("Pods that keep crashing: {count} ({names})")),
    ("image", Level.RED, None, Text("Pods whose image cannot be loaded: {count} ({names})")),
    ("start", Level.RED, None, Text("Pods that cannot be started: {count} ({names})")),
    ("unscheduled", Level.YELLOW, GRACE, Text("Pods that no node takes: {count} ({names})")),
    ("not_ready", Level.YELLOW, GRACE, Text("Pods that do not get ready: {count} ({names})")),
    ("unknown", Level.YELLOW, None, Text("Pods in an unknown state: {count} ({names})")),
    ("terminating", Level.YELLOW, STUCK, Text("Pods that cannot be ended: {count} ({names})")),
    ("failed", Level.YELLOW, None, Text("Failed pods that were left behind: {count} ({names})")),
    ("job", Level.YELLOW, None, Text("Failed jobs: {count} ({names})")),
)


@rule("pods")
def _pods(c: Context) -> Found:
    s = c.snapshot
    for kind, level, period, text in _PODS:
        names = [
            _pod_name(problem)
            for problem in s.pod_problems
            if problem.kind == kind and (period is None or c.lasts(problem.since, period))
        ]
        yield from _listed(level, text, names)
    for problem in s.pod_problems:
        if problem.kind == "restarts":
            text = Text("Restarts of {name}: {count}", name=problem.name, count=problem.restarts)
            yield _by(c.limits.container_restarts, problem.restarts, text)
    if s.pods:
        yield Reason(Level.GREEN, Text("All pods are fine: {count}", count=s.pods))
    elif "pods" not in s.missing:
        yield Reason(Level.NOTHING, Text("There are no pods."))


def _pod_name(problem: PodProblem) -> str:
    return f"{problem.name}: {problem.detail}" if problem.detail else problem.name


@rule("volumes")
def _volumes(c: Context) -> Found:
    s = c.snapshot
    lost = [claim.name for claim in s.open_claims if claim.lost]
    yield from _listed(Level.RED, Text("Lost volumes: {count} ({names})"), lost)
    waiting = [
        claim.name for claim in s.open_claims if not claim.lost and c.lasts(claim.since, GRACE)
    ]
    yield from _listed(
        Level.YELLOW, Text("Volumes that are not provided: {count} ({names})"), waiting
    )
    if s.claims:
        # Reading it needs a right that also gives access to the nodes.
        yield _unknown(Text("How full volumes are cannot be read without far-reaching rights."))
    elif "volumes" not in s.missing:
        yield Reason(Level.NOTHING, Text("There are no volumes."))


@rule("certificates")
def _certificates(c: Context) -> Found:
    earliest: Reason | None = None
    least = float("inf")
    for entry in c.snapshot.certificates:
        name = entry.name
        if entry.problem and entry.name != health.API_CERTIFICATE:
            text = Text("{name} was not issued: {reason}", name=name, reason=entry.problem)
            yield Reason(Level.YELLOW, text)
        if entry.not_after is None:
            if not entry.problem:
                yield _unknown(Text("The expiry of {name} is unknown.", name=name))
            elif entry.name == health.API_CERTIFICATE:
                yield _unknown(
                    Text(
                        "The certificate of {name} could not be read: {reason}",
                        name=name,
                        reason=entry.problem,
                    )
                )
            continue
        days = (entry.not_after - c.now).total_seconds() / 86400
        date = entry.not_after.date().isoformat()
        if days < 0:
            text = Text("{name} expired on {date}.", name=name, date=date)
        else:
            text = Text("{name} is valid until {date}.", name=name, date=date)
        reason = _by(c.limits.certificate_days, days, text)
        if days >= 0 and entry.renewal_at and c.now < entry.renewal_at:
            # Some are only valid for a day. They are replaced long before.
            reason = Reason(Level.GREEN, text)
        if reason.level is not Level.GREEN:
            yield reason
        elif days < least:
            earliest, least = reason, days
    if earliest:
        yield earliest


_APPS = (
    ("failed", Level.RED, Text("Failed in {tool}: {count} ({names})")),
    ("differs", Level.YELLOW, Text("Different from Git in {tool}: {count} ({names})")),
    ("unknown", Level.YELLOW, Text("Unknown state in {tool}: {count} ({names})")),
    ("paused", Level.YELLOW, Text("Paused in {tool}: {count} ({names})")),
)


@rule("gitops")
def _gitops(c: Context) -> Found:
    s = c.snapshot
    for tool in s.tools:
        for state, level, text in _APPS:
            names = [
                _app_name(app) for app in s.app_problems if (app.tool, app.state) == (tool, state)
            ]
            yield from _listed(level, text, names, tool=tool)
    if s.tools:
        text = Text("{tool}: everything as in Git ({count})", tool=", ".join(s.tools), count=s.apps)
        yield Reason(Level.GREEN, text)
    elif "gitops" not in s.missing:
        yield Reason(Level.NOTHING, Text("Neither ArgoCD nor Flux is installed."))


_TOOLS = (owners.ARGO, owners.FLUX, owners.HELM, owners.K3S)


@rule("owners")
def _owners(c: Context) -> Found:
    """Who manages each application. A wrong guess would later change the wrong place."""
    found = c.snapshot.owners
    if found is None:
        if "owners" not in c.snapshot.missing:
            yield _unknown(Text("It is unknown who manages the applications."))
        return
    if not found:
        yield Reason(Level.NOTHING, Text("There are no applications."))
        return
    unclear = [
        Text("{app}: {reason}", app=app, reason=owner.doubt or "")
        for app, owner in found.items()
        if owner.tool == owners.UNCLEAR
    ]
    if unclear:
        # Each with its reason, so the sentences stay translatable. Five are enough to start with.
        text = Text("Owner unclear: {count} ({names})", count=len(unclear), names=unclear[:5])
        yield Reason(Level.YELLOW, text)
    counts = [
        Text("{tool}: {count}", tool=tool or Text("nobody"), count=count)
        for tool in (*_TOOLS, owners.NOBODY)
        if (count := sum(owner.tool == tool for owner in found.values()))
    ]
    if len(unclear) < len(found):
        yield Reason(Level.GREEN, Text("Managed by: {tools}", tools=counts))


def _app_name(app: App) -> str:
    return f"{app.name}: {app.detail}" if app.detail else app.name


@cache
def _support_table() -> lifecycle.EolTable:
    return lifecycle.load_table(SUPPORT_TABLE)


@rule("support")
def _support(c: Context) -> Found:
    s, version = c.snapshot, health.minor(c.snapshot.version)
    if s.provider:
        text = Text(
            "{provider} has its own support dates. Version: {version}",
            provider=s.provider,
            version=s.version,
        )
        yield _unknown(text)
        return
    life = lifecycle.resolve(
        Lifecycle(),
        OsInfo(id="kubernetes", version_id=version),
        table=_support_table(),
        today=c.now.date(),
    )
    if life.eol_date is None:
        yield _unknown(Text("The end of support of Kubernetes {name} is unknown.", name=version))
        return
    system, date = f"Kubernetes {version}", life.eol_date.isoformat()
    if life.days_to_eol < 0:
        text = Text("Support for {system} ended on {date}.", system=system, date=date)
    else:
        text = Text("{system} is supported until {date}.", system=system, date=date)
    yield _by(c.limits.support_days, life.days_to_eol, text)
    if life.status is LifecycleStatus.STALE:
        yield _unknown(Text("The list of support dates is outdated. Please update Hlidskjalf."))


@rule("cves")
def _cves(c: Context) -> Found:
    """Rated in _apply, here only for the order of the rules."""
    return iter(())
