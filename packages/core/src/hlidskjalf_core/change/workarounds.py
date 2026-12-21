# SPDX-License-Identifier: Apache-2.0
"""Plans for blocking kernel modules, and for undoing that once it is not needed any more."""

from __future__ import annotations

import datetime as dt
import uuid

from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change import policies
from hlidskjalf_core.change.models import Cve, ModuleBlock, Plan
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import HOST, PACKAGES
from hlidskjalf_core.cve import match, workarounds
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.cve.service import CVES
from hlidskjalf_core.cve.workarounds import Workaround
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace


def known(workspace: Workspace) -> list[Workaround]:
    """The maintained list and the own entries of the workspace."""
    own = policies.load(workspace).module_workarounds
    return [*workarounds.KNOWN, *(Workaround(**entry.model_dump()) for entry in own)]


def offers(workspace: Workspace, database: Database, host: str) -> dict[str, list[str]]:
    """Modules that could be blocked on this server, with its open vulnerabilities."""
    _, _, report = _stored(database, host)
    found: dict[str, list[str]] = {}
    for entry in known(workspace):
        if report and any(f.id == entry.cve and not f.workaround for f in report.findings):
            found.setdefault(entry.module, []).append(entry.cve)
    return found


def block(workspace: Workspace, database: Database, host: str, module: str) -> Plan:
    """Save a plan for blocking a module that is on the list."""
    entries = [entry for entry in known(workspace) if entry.module == module]
    if not entries:
        raise ChangeError("There is no known workaround with the module {name}.", name=module)
    plan = _plan(database, host, "block", module, [entry.cve for entry in entries])
    plan.modules[0].effects = [entry.effect for entry in entries if entry.effect]
    return _save(database, plan)


def unblock(database: Database, host: str, module: str) -> Plan:
    """Save a plan for undoing a block that Hlidskjalf made."""
    snapshot, _, _ = _stored(database, host)
    entry = workarounds.blocks(snapshot).get(module)
    if entry is None or not entry.own:
        raise ChangeError(
            "Hlidskjalf did not block the module {name} on {host}.", name=module, host=host
        )
    return _save(database, _plan(database, host, "unblock", module, entry.cves))


def _plan(database: Database, host: str, action: str, module: str, cves: list[str]) -> Plan:
    snapshot, listed, report = _stored(database, host)
    if snapshot is None:
        raise ChangeError("There is no data from {host} yet.", host=host)
    manager = plans.manager_of(snapshot, listed)
    if not manager:
        raise ChangeError("Changes of {host} are not possible with this app.", host=host)
    cves = sorted(set(cves))
    plan = Plan(
        id=uuid.uuid4().hex,
        host=host,
        created_at=dt.datetime.now(dt.UTC),
        manager=manager,
        action=action,
        scope="packages",
        modules=[ModuleBlock(name=module, cves=cves)],
    )
    # Nothing found only means something if the running kernel could be matched.
    now = dt.datetime.now(dt.UTC)
    if report and report.kernel_known:
        plan.compared = not match.age_gap(report.database_at, now)
    seen = set()
    for finding in report.findings if report else ():
        if finding.id in cves and not finding.image and finding.id not in seen:
            seen.add(finding.id)
            plan.remaining.append(plans.cve(finding))
    return plan


def _save(database: Database, plan: Plan) -> Plan:
    database.add_plan(plan.id, plan.host, plan.created_at, plan.model_dump(mode="json"))
    return plan


def _stored(
    database: Database, host: str
) -> tuple[HostSnapshot | None, dict | None, Report | None]:
    answer = database.latest_snapshot(host, HOST, answered=True)
    listed = database.latest_snapshot(host, PACKAGES)
    report = database.latest_snapshot(host, CVES)
    return (
        parse_document(answer[1], host=host) if answer else None,
        listed[1] if listed else None,
        Report.model_validate(report[1]) if report else None,
    )


def still_open(module: ModuleBlock, current: Plan) -> list[Cve]:
    """Vulnerabilities of a block that the server has right now, by a fresh comparison."""
    return [cve for cve in [*current.remaining, *current.after_reboot] if cve.id in module.cves]
