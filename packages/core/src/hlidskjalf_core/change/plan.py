# SPDX-License-Identifier: Apache-2.0
"""Works out what an update of a server would do, and which vulnerabilities it fixes."""

from __future__ import annotations

import datetime as dt
import threading
import uuid
from collections.abc import Iterable
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from hlidskjalf_core.change import forecast, jobs, policies
from hlidskjalf_core.change.models import APPROVAL_AGE, Cve, ModuleBlock, Plan, Scope
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import HOST, PACKAGES
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.cve import feeds, match
from hlidskjalf_core.cve import workarounds as marks
from hlidskjalf_core.cve.models import Finding, Gap, ranking
from hlidskjalf_core.cve.service import CVES
from hlidskjalf_core.cve.trivy import Trivy
from hlidskjalf_core.errors import ChangeError, CveError
from hlidskjalf_core.nodes import drain
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace

# Refreshing and calculating, on a slow server with a slow connection.
PLAN_SECONDS = 900


def create(
    workspace: Workspace,
    database: Database,
    host: str,
    scope: Scope,
    *,
    cache: Path,
    names: Iterable[str] = (),
    removals: bool = False,
    credentials: Credentials | None = None,
    cancel: threading.Event | None = None,
) -> Plan:
    """Ask the server for the transaction and save the plan.

    This refreshes the package data on the server. The saved plan is the record of it,
    so there is one even if no transaction could be worked out.
    """
    answer = database.latest_snapshot(host, HOST, answered=True)
    if not answer:
        raise ChangeError("There is no data from {host} yet.", host=host)
    snapshot = parse_document(answer[1], host=host)
    manager = manager_of(snapshot, (database.latest_snapshot(host, PACKAGES) or (0, None))[1])
    if not manager:
        raise ChangeError("Updates of {host} are not possible with this app.", host=host)
    rules = policies.for_host(workspace, host)
    plan = Plan(
        id=uuid.uuid4().hex,
        host=host,
        created_at=dt.datetime.now(dt.UTC),
        manager=manager,
        scope=scope,
        names=sorted(set(names)),
        removals=removals,
        exclude=rules.held_packages(),
    )
    result = jobs._ask(
        workspace,
        host,
        {"command": "plan", **plan.question()},
        credentials,
        seconds=PLAN_SECONDS,
        cancel=cancel,
    )
    if result["state"] != "planned":
        plan.problem = f"{result['state']}: {result.get('reason') or '?'}"
    else:
        plan = Plan.model_validate(
            plan.model_dump()
            | {key: result[key] for key in ("changes", "skipped", "held")}
            | {key: result.get(key) for key in ("download", "extra")}
            | {key: result.get(key) or "" for key in ("problem", "refresh_problem")}
        )
    plan.node = drain.find(workspace, database, host)
    if not plan.problem:
        compare(plan, database, snapshot, Trivy(cache / "trivy", cancel), cache)
        for cve in plan.remaining:
            cve.accepted = rules.accepted(cve.id)
        plan.unblock = removable(plan, snapshot)
    database.add_plan(plan.id, host, plan.created_at, plan.model_dump(mode="json"))
    return plan


def manager_of(snapshot: HostSnapshot, listed: dict[str, Any] | None) -> str:
    """apt or dnf, or an empty text if this app cannot change the server."""
    manager = snapshot.packages.manager
    if manager == "unknown" and listed:
        # A new server without any package data. The plan is what fetches them.
        manager = {"dpkg-status": "apt", "rpm-list": "dnf"}.get(listed["format"], manager)
    return manager if manager in ("apt", "dnf") else ""


def load(database: Database, name: str) -> Plan | None:
    stored = database.plan(name)
    return Plan.model_validate(stored) if stored else None


def removable(plan: Plan, snapshot: HostSnapshot) -> list[ModuleBlock]:
    """Own blocks that are not needed any more once the kernel of this update runs."""
    if not plan.compared:
        return []
    fixed = {entry.id for entry in plan.after_reboot} - {entry.id for entry in plan.remaining}
    return [
        ModuleBlock(name=entry.name, cves=entry.cves)
        for entry in marks.blocks(snapshot).values()
        if entry.own and entry.cves and fixed.issuperset(entry.cves)
    ]


def pending(database: Database) -> list[Plan]:
    """The newest plan of each server, unless it was started or is too old."""
    limit = dt.datetime.now(dt.UTC) - APPROVAL_AGE
    newest: dict[str, tuple[Any, bool]] = {}
    for payload, started in database.plans_since(limit):
        newest.pop(payload["host"], None)
        newest[payload["host"]] = (payload, started)
    return [Plan.model_validate(payload) for payload, started in newest.values() if not started]


def compare(
    plan: Plan, database: Database, snapshot: HostSnapshot, trivy: Trivy, cache: Path
) -> None:
    """Match the packages as they are and as they would be. The difference is the effect."""
    stored = database.latest_snapshot(plan.host, PACKAGES)
    if not stored:
        plan.gaps.append(
            Gap("The effect on vulnerabilities is unknown, the package list is missing.")
        )
        return
    if "advisories" in stored[1]:  # Fedora, which is not matched with Trivy
        if stored[1]["advisories"] is None:
            plan.gaps.append(
                Gap("The effect on vulnerabilities is unknown, dnf did not list security updates.")
            )
            return
    elif trivy.database_at() is None:
        plan.gaps.append(
            Gap("The effect on vulnerabilities is unknown, the vulnerability data is missing.")
        )
        return
    listed = stored[1]
    try:
        if outdated := forecast.outdated(listed, plan.changes):
            plan.gaps.append(
                Gap(
                    "The stored package list is older than these packages: {names}",
                    names=", ".join(outdated[:10]),
                )
            )
        before, gaps = match.packages_of(snapshot, listed, trivy)
        after = before
        if plan.changes:
            after, _ = match.packages_of(*forecast.after(snapshot, listed, plan.changes), trivy)
    except (CveError, OSError, ValueError, KeyError) as exc:
        plan.gaps.append(Gap("The effect on vulnerabilities is unknown: {reason}", reason=str(exc)))
        return
    marks.mark(before, snapshot)
    known = feeds.load(cache, download=False)
    plan.gaps += [*gaps, *match.age_gap(trivy.database_at(), dt.datetime.now(dt.UTC))]
    images = (database.latest_snapshot(plan.host, CVES) or (None, {}))[1].get("findings") or []
    sort(plan, before, after, [Finding.model_validate(e) for e in images if e.get("image")], known)


def cve(finding: Finding) -> Cve:
    return Cve(
        id=finding.id,
        package=finding.image or finding.package,
        severity=finding.severity,
        exploited=finding.exploited,
        workaround=finding.workaround,
    )


def sort(
    plan: Plan,
    before: list[Finding],
    after: list[Finding],
    images: list[Finding],
    known: feeds.Feeds,
) -> None:
    """Every vulnerability from before ends up in exactly one of the three lists."""
    later = {(finding.id, finding.package): finding for finding in after}
    planned = {change.name for change in plan.changes}
    skipped = {entry.name for entry in plan.skipped}
    seen = set()
    for finding in [*before, *images]:
        known.enrich(finding)
    for finding in sorted([*before, *images], key=ranking):
        entry = cve(finding)
        rest = later.get((finding.id, finding.package))
        if finding.image:
            target, entry.reason = plan.remaining, "image"
        elif rest is None and finding.package != "kernel":
            target = plan.fixed
        elif rest is None or rest.needs_reboot:
            target = plan.after_reboot
        else:
            target, entry.reason = plan.remaining, _reason(plan, rest, planned, skipped)
        key = (entry.id, entry.package, entry.reason)
        if key not in seen:
            seen.add(key)
            target.append(entry)
    plan.compared = True


def _reason(plan: Plan, finding: Finding, planned: set[str], skipped: set[str]) -> Any:
    if finding.hint_from:
        return "hint"
    if not finding.fixed:
        return "no_update"
    if any(
        fnmatchcase(name, held) for name in finding.packages for held in [*plan.held, *plan.exclude]
    ):
        return "held"
    if skipped.intersection(finding.packages):
        return "not_planned"
    # Packages of the same source can be left out one by one.
    if plan.scope == "all" or planned.issuperset(finding.packages):
        return "not_offered"
    return "not_planned"
