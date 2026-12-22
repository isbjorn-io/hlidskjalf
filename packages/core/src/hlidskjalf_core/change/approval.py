# SPDX-License-Identifier: Apache-2.0
"""The approval of a user, without which no job starts.

An approval names plans by their id. Plans and approvals are read from the
database, where neither can be changed afterwards. So what is carried out is
what was approved, whatever a caller holds in memory.
"""

from __future__ import annotations

import datetime as dt
import getpass
import uuid
from collections.abc import Collection, Mapping, Sequence

from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change.models import Approval, ApprovedPlan, Check, Plan, Preflight
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.storage import APPROVAL, Database
from hlidskjalf_core.workspace import Workspace


def approve(
    workspace: Workspace,
    database: Database,
    preflights: Sequence[Preflight],
    *,
    typed_name: str = "",
    removals: Mapping[str, Collection[str]] | None = None,
    reboots: Collection[str] = (),
) -> Approval:
    """Record that the user approves these plans, to be carried out in this order.

    `preflights` are the ones the user was shown, `removals` the packages whose
    removal was confirmed for each server, `reboots` the servers to restart afterwards.
    """
    # Read again: the workspace may have become productive since it was opened.
    config = workspaces.load(workspace.root).config
    now = _now()
    if not preflights:
        raise ChangeError("No server is selected.")
    items = []
    for preflight in preflights:
        host = preflight.host
        if any(item.host == host for item in items):
            raise ChangeError("{host} is selected twice.", host=host)
        plan = _plan(database, preflight.plan, host)
        if not plan.executable or not preflight.allows(plan, now):
            raise _not_cleared(host)
        confirmed = set((removals or {}).get(host, ()))
        missing = [change.name for change in plan.removed if change.name not in confirmed]
        if missing:
            raise ChangeError(
                "The removal of these packages from {host} is not confirmed: {names}",
                host=host,
                names=", ".join(missing),
            )
        items.append(
            ApprovedPlan(plan=plan.id, host=host, preflight=preflight, reboot=host in reboots)
        )
    if unknown := set(reboots) - {item.host for item in items}:
        raise ChangeError("The plan for {host} does not exist.", host=min(unknown))
    if config.production and typed_name.strip() != config.name:
        raise ChangeError(
            "For a production workspace its name has to be typed: {name}", name=config.name
        )
    approval = Approval(
        id=uuid.uuid4().hex,
        workspace=str(config.id),
        name=config.name,
        production=config.production,
        user=_user(),
        approved_at=now,
        items=items,
    )
    database.add_entry(approval.id, APPROVAL, "", now, approval.model_dump(mode="json"))
    return approval


def load(database: Database, name: str) -> Approval | None:
    stored = database.entry(name, APPROVAL)
    return Approval.model_validate(stored) if stored else None


def valid(workspace: Workspace, database: Database, name: str) -> Approval:
    """The approval, if it still counts in this workspace."""
    config = workspaces.load(workspace.root).config
    approval = load(database, name)
    if approval is None or approval.workspace != str(config.id):
        raise ChangeError("There is no approval for this.")
    if config.production and not approval.production:
        raise ChangeError("The workspace is a production workspace since the approval.")
    if not approval.in_time(_now()):
        raise ChangeError("The approval has expired, it is valid for 24 hours.")
    return approval


def plan_for(
    workspace: Workspace, database: Database, name: str, host: str, preflight: Preflight
) -> Plan:
    """The plan that may be carried out on this server right now, or an error."""
    approval = valid(workspace, database, name)
    item = next((item for item in approval.items if item.host == host), None)
    if item is None:
        raise ChangeError("There is no approval for this.")
    plan = _plan(database, item.plan, host)
    if not preflight.allows(plan, _now()):
        raise _not_cleared(host)
    if added := preflight.added_since(item.preflight, _same_cluster(database, approval, plan)):
        raise ChangeError(
            "{host} needs a new approval, the checks found something that was not in it: {reason}",
            host=host,
            reason=[check.text for check in added],
        )
    return plan


def _same_cluster(database: Database, approval: Approval, plan: Plan) -> list[Check]:
    """What was shown for other nodes of the same cluster in this approval.

    Draining one node moves its pods to the others. That a workload shown for the
    first node turns up at the next one is then nothing new.
    """
    if plan.node is None:
        return []
    found = []
    for other in approval.items:
        if other.host == plan.host:
            continue
        stored = database.plan(other.plan)
        node = stored and Plan.model_validate(stored).node
        if node and node.cluster == plan.node.cluster and node.cluster_id == plan.node.cluster_id:
            found += [check for check in other.preflight.open if check.name == "node"]
    return found


def _plan(database: Database, name: str, host: str) -> Plan:
    stored = database.plan(name)
    if stored is None or stored["host"] != host:
        raise ChangeError("The plan for {host} does not exist.", host=host)
    return Plan.model_validate(stored)


def _not_cleared(host: str) -> ChangeError:
    return ChangeError("The update of {host} is not cleared by the checks.", host=host)


def _user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):  # a user without an entry in the system
        return "?"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
