# SPDX-License-Identifier: Apache-2.0
"""Works out the report from the protocol and the latest results in the database."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from hlidskjalf_core import inventory
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change import protocol
from hlidskjalf_core.change.models import Result
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import service as cluster_service
from hlidskjalf_core.cluster.clusters import Cluster as ListedCluster
from hlidskjalf_core.collect import service
from hlidskjalf_core.cve import overview
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import SEVERITIES
from hlidskjalf_core.direct import plan as direct_plans
from hlidskjalf_core.direct import run as direct
from hlidskjalf_core.files import write_atomic
from hlidskjalf_core.gitops import plan as merge_plans
from hlidskjalf_core.gitops import run as gitops
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.nodes import left
from hlidskjalf_core.rating import clusters as cluster_rating
from hlidskjalf_core.rating import rules
from hlidskjalf_core.rating.rules import Rating
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.report.models import (
    Attention,
    Change,
    Cluster,
    Period,
    Report,
    Server,
    Summary,
    Unchecked,
    Vulnerability,
)
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.unchecked import unchecked, unknown
from hlidskjalf_core.workspace import Workspace

# Shown in the list of things that need attention. Vulnerabilities have their own list.
_ATTENTION = (Level.RED, Level.YELLOW)
_GONE = Text("The plan is no longer stored.")
_NOT_STARTED = Text("The change had stopped before this server.")


def previous_month(today: dt.date, zone: dt.tzinfo | None = None) -> Period:
    """The whole calendar month before `today`. Without a zone in local time."""
    first = today.replace(day=1)
    start = (first - dt.timedelta(days=1)).replace(day=1)
    return days(start, first - dt.timedelta(days=1), zone)


def days(first: dt.date, last: dt.date, zone: dt.tzinfo | None = None) -> Period:
    """From the start of the first day to the end of the last one.

    Without a zone in local time, with summer time as it applies on each of the two days.
    """

    def midnight(day: dt.date) -> dt.datetime:
        naive = dt.datetime.combine(day, dt.time())
        return naive.replace(tzinfo=zone) if zone else naive.astimezone()

    return Period(start=midnight(first), end=midnight(last + dt.timedelta(days=1)))


def build(
    workspace: Workspace,
    database: Database,
    period: Period,
    *,
    now: dt.datetime | None = None,
    hosts: list[Host] | None = None,
    clusters: list[ListedCluster] | None = None,
) -> Report:
    now = now or dt.datetime.now(dt.UTC)
    hosts = inventory.read_hosts(workspace) if hosts is None else hosts
    clusters = cluster_list.load(workspace) if clusters is None else clusters
    names = [host.name for host in hosts]
    states = service.states(database, names)
    reports = cve.reports(database, names)
    cluster_states = cluster_service.states(database, clusters)
    cluster_reports = cve.reports(database, [c.name for c in clusters], cve.CLUSTER_CVES)
    limits = workspace.config.thresholds
    ratings = {
        name: rules.evaluate(states.get(name), reports.get(name), limits, now) for name in names
    }
    cluster_ratings = {
        c.name: cluster_rating.evaluate(
            cluster_states.get(c.name), limits, now, cluster_reports.get(c.name)
        )
        for c in clusters
    }

    done = sorted(
        [*_updates(database, period), *_merges(database, period), *_directs(database, period)],
        key=lambda change: (change.approved_at, change.started_at or change.approved_at),
    )
    exposed = {host.name for host in hosts if host.exposed}
    found = _vulnerabilities({**cluster_reports, **reports}, exposed)
    attention = list(_attention({**ratings, **cluster_ratings}))
    attention += [
        Attention(
            place=cluster,
            level=Level.YELLOW,
            area="node",
            text=Text("Node {node} is still cordoned since {since}.", node=node, since=since),
        )
        for cluster, node, since in left.cordoned(workspace, database)
    ]
    gaps = [
        *_unchecked(
            (name, entry)
            for name in names
            for entry in unchecked(states.get(name), reports.get(name), ratings[name])
        ),
        *_unchecked(
            (c.name, entry)
            for c in clusters
            for entry in unknown(cluster_ratings[c.name], cluster_reports.get(c.name))
        ),
    ]
    servers = [_server(database, host, states.get(host.name), ratings[host.name]) for host in hosts]
    cluster_facts = [
        _cluster(database, c, cluster_states.get(c.name), cluster_ratings[c.name]) for c in clusters
    ]
    dates = [r.database_at for r in [*reports.values(), *cluster_reports.values()] if r.database_at]
    return Report(
        workspace=workspace.config.name,
        workspace_id=workspace.id,
        production=workspace.config.production,
        period=period,
        created_at=now,
        summary=_summary(servers, cluster_facts, done, found, gaps),
        done=done,
        open=found,
        attention=attention,
        unchecked=gaps,
        servers=servers,
        clusters=cluster_facts,
        database_at=min(dates, default=None),
    )


def save_json(report: Report, path: Path) -> None:
    write_atomic(path, report.model_dump_json(indent=2) + "\n", mode=0o600)


# --- what was done ------------------------------------------------------------------


def _updates(database: Database, period: Period) -> Iterator[Change]:
    for record in protocol.records(database):
        approval = record.approval
        if approval.approved_at not in period:
            continue
        for server in record.servers:
            plan = server.load_plan(database)
            state = server.state
            reason = Text("{reason}", reason=server.reason) if server.reason else None
            if state == "untouched" and record.end and record.end.host == server.host:
                # Cancelled, or stopped by the check right before the update.
                state = "cancelled" if record.end.state == "cancelled" else "failed"
                reason = record.end.reason
            elif state == "untouched" and record.end:
                reason = _NOT_STARTED
            fixed, confirmed = _fixed(server, plan) if state == "done" else ([], False)
            node = server.node or (plan.node if plan else None)
            yield Change(
                approval=approval.id,
                kind=plan.action if plan else "update",
                place=server.host,
                what=_what(plan),
                approved_by=approval.user,
                approved_at=approval.approved_at,
                production=approval.production,
                started_at=server.started_at,
                finished_at=server.finished_at,
                state=state,
                reason=reason,
                fixed=fixed,
                confirmed=confirmed,
                rebooted=server.rebooted_at is not None,
                node=node.node if node else "",
                cluster=node.cluster if node else "",
            )


def _fixed(server: protocol.ServerRecord, plan: plans.Plan | None) -> tuple[list[str], bool]:
    if plan is None:
        return [], False
    rebooted = server.rebooted_at is not None
    expected = list(
        dict.fromkeys(cve.id for cve in [*plan.fixed, *(plan.after_reboot if rebooted else ())])
    )
    checks = server.follow_up.checks if server.follow_up else []
    confirmed = any(c.name == "cves" and c.result is Result.PASSED for c in checks)
    return expected, confirmed and bool(expected)


def _what(plan: plans.Plan | None) -> Text:
    if plan is None:
        return _GONE
    if plan.action == "block":
        return Text("Kernel modules blocked: {names}", names=_names(m.name for m in plan.modules))
    if plan.action == "unblock":
        return Text(
            "Blocks of kernel modules removed: {names}", names=_names(m.name for m in plan.unblock)
        )
    return Text("Packages updated: {count}", count=len(plan.changes))


def _merges(database: Database, period: Period) -> Iterator[Change]:
    for record in gitops.records(database):
        approval = record.approval
        if approval.approved_at not in period:
            continue
        plan = merge_plans.load(database, approval.plan)
        end = record.end
        state = end.state if end else "open"
        fixed: list[str] = []
        confirmed = False
        if state == "done" and record.follow_up:
            fixed, confirmed = list(dict.fromkeys(record.follow_up.gone)), True
        elif state == "done" and plan:
            fixed = list(dict.fromkeys(v.id for v in plan.fixed))
        yield Change(
            approval=approval.id,
            kind="merge_request",
            place=approval.cluster,
            what=Text(
                "Merge request for {app}: {image} to {target}",
                app=plan.app,
                image=plan.image,
                target=plan.target,
            )
            if plan
            else _GONE,
            approved_by=approval.user,
            approved_at=approval.approved_at,
            production=approval.production,
            started_at=record.opened_at,
            finished_at=record.ended_at,
            state=state,
            reason=end.reason if end else None,
            fixed=fixed,
            confirmed=confirmed and bool(fixed),
            url=record.opened.url if record.opened else "",
        )


def _directs(database: Database, period: Period) -> Iterator[Change]:
    for record in direct.records(database):
        approval = record.approval
        if approval.approved_at not in period:
            continue
        plan = direct_plans.load(database, approval.plan)
        end = record.end
        state = end.state if end else ("open" if record.started_at else "untouched")
        if plan is None:
            what = _GONE
        elif plan.change == "chart":
            what = Text(
                "{app}: chart {chart} {version} to {target} with {way}",
                app=plan.app,
                chart=plan.chart,
                version=plan.version,
                target=plan.target,
                way=plan.way,
            )
        else:
            what = Text(
                "{app}: image {image} to {target} with {way}",
                app=plan.app,
                image=plan.image,
                target=plan.target,
                way=plan.way,
            )
        fixed = list(dict.fromkeys(v.id for v in plan.fixed)) if plan and state == "done" else []
        yield Change(
            approval=approval.id,
            kind="direct",
            place=approval.cluster,
            what=what,
            approved_by=approval.user,
            approved_at=approval.approved_at,
            production=approval.production,
            started_at=record.started_at,
            finished_at=record.ended_at,
            state=state,
            reason=end.reason if end else None,
            fixed=fixed,
        )


# --- what is open now ---------------------------------------------------------------


def _vulnerabilities(reports: dict, exposed: set[str]) -> list[Vulnerability]:
    """One entry per vulnerability, merged over its packages. The most urgent first."""
    found: dict[str, Vulnerability] = {}
    for entry in overview.entries(reports, exposed):
        finding = entry.finding
        known = found.get(finding.id)
        if known is None:
            known = found[finding.id] = Vulnerability(
                id=finding.id,
                severity=finding.severity if finding.severity in SEVERITIES else "UNKNOWN",
                exploited=finding.exploited,
                fix=finding.fixed,
                reboot=finding.needs_reboot,
                title=finding.title,
                mitigated=True,
            )
        known.packages = sorted({*known.packages, finding.package})
        known.places = list(dict.fromkeys([*known.places, *entry.hosts]))
        known.exposed = known.exposed or entry.exposed
        known.mitigated = known.mitigated and all(f.workaround for _, f in entry.where)
    return list(found.values())


def _attention(ratings: dict[str, list[Rating]]) -> Iterator[Attention]:
    for place, found in ratings.items():
        for rating in found:
            if rating.rule == "cves":
                continue
            for reason in rating.reasons:
                if reason.level in _ATTENTION:
                    yield Attention(
                        place=place, level=reason.level, area=rating.rule, text=reason.text
                    )


def _unchecked(entries: Iterable[tuple[str, object]]) -> list[Unchecked]:
    """Each gap once: a server never asked has the same reason for every rule."""
    found: dict[tuple, Unchecked] = {}
    for place, entry in entries:
        key = (place, entry.text.template, repr(entry.text.params))
        if key not in found:
            found[key] = Unchecked(place=place, area=entry.area, text=entry.text)
    return list(found.values())


def _server(
    database: Database, host: Host, state: service.State | None, ratings: list[Rating]
) -> Server:
    matched = database.latest_snapshot(host.name, cve.CVES)
    facts = Server(
        name=host.name,
        address=host.address,
        exposed=host.exposed,
        level=rules.overall(ratings),
        matched_at=matched[0] if matched else None,
    )
    if state is not None:
        snapshot = state.snapshot
        facts.collected_at, facts.reachable = state.collected_at, snapshot.reachable
        if snapshot.reachable:
            facts.system = snapshot.display_os
            facts.kernel = snapshot.identity.kernel.release
    return facts


def _cluster(
    database: Database,
    listed: ListedCluster,
    state: cluster_service.State | None,
    ratings: list[Rating],
) -> Cluster:
    matched = database.latest_snapshot(listed.name, cve.CLUSTER_CVES)
    facts = Cluster(
        name=listed.name,
        level=rules.overall(ratings),
        matched_at=matched[0] if matched else None,
    )
    if state is not None:
        snapshot = state.snapshot
        facts.collected_at, facts.reachable = state.collected_at, snapshot.reachable
        facts.version, facts.nodes = snapshot.version, len(snapshot.nodes)
    return facts


def _summary(
    servers: list[Server],
    clusters: list[Cluster],
    done: list[Change],
    found: list[Vulnerability],
    gaps: list[Unchecked],
) -> Summary:
    fixed = {cve_id for change in done for cve_id in change.fixed}
    confirmed = {cve_id for change in done if change.confirmed for cve_id in change.fixed}
    severities = Counter(entry.severity for entry in found)
    return Summary(
        servers=len(servers),
        clusters=len(clusters),
        levels=dict(Counter(str(entry.level) for entry in [*servers, *clusters])),
        changes=dict(Counter(change.state for change in done)),
        fixed=len(fixed),
        confirmed=len(confirmed),
        open={severity: severities[severity] for severity in SEVERITIES},
        exploited=sum(1 for entry in found if entry.exploited),
        unchecked=len(gaps),
    )


def _names(names: Iterable[str]) -> str:
    return ", ".join(names)
