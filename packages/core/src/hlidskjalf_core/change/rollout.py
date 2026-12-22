# SPDX-License-Identifier: Apache-2.0
"""Carries out an approval: one server after the other, and stops at the first problem.

A server is finished when it was updated, restarted if that was approved, and
compared with its state before. Only then the next one starts.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from hlidskjalf_core.change import approval as approvals
from hlidskjalf_core.change import followup, jobs, policies, preflight, protocol, workarounds
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import (
    Approval,
    ApprovedPlan,
    End,
    FollowUp,
    Look,
    Plan,
    Preflight,
    Result,
    module_names,
)
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.collect import service
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import ChangeError, HlidError
from hlidskjalf_core.nodes import drain
from hlidskjalf_core.nodes.models import Drained
from hlidskjalf_core.storage import (
    BEGIN,
    CORDONED,
    END,
    FOLLOW_UP,
    PREFLIGHT,
    REBOOT,
    REBOOTED,
    UNBLOCK,
    UNCORDONED,
    Database,
)
from hlidskjalf_core.text import Text, sentences
from hlidskjalf_core.workspace import Workspace

# Large servers take many minutes to start.
BOOT_SECONDS = 900
BOOT_POLL_SECONDS = 5
REFUSED = ("denied", "unsupported", "invalid", "busy")


@dataclass(frozen=True)
class Control:
    """How another thread can end a rollout. A started server is never cut off."""

    # Finish the current server and do not start another one.
    stop: threading.Event = field(default_factory=threading.Event)
    # The app closes. The job goes on without it and is looked up at the next start.
    leave: threading.Event = field(default_factory=threading.Event)

    def close(self) -> None:
        self.leave.set()
        self.stop.set()


Phase = Literal[
    "checking",
    "checked",
    "draining",
    "updating",
    "rebooting",
    "following_up",
    "followed_up",
    "uncordoning",
    "unblocking",
]


@dataclass(frozen=True)
class Progress:
    host: str
    phase: Phase
    preflight: Preflight | None = None
    status: jobs.Status | None = None
    follow_up: FollowUp | None = None


@dataclass(frozen=True)
class _Context:
    workspace: Workspace
    database: Database
    on_progress: Callable[[Progress], None]
    credentials: Mapping[str, Credentials]
    control: Control
    cache: Path | None
    # For the kubeconfigs of clusters whose nodes are updated.
    trust: Trust | None = None


def run(
    workspace: Workspace,
    database: Database,
    approval: str,
    on_progress: Callable[[Progress], None],
    *,
    cache: Path | None = None,
    credentials: Mapping[str, Credentials] | None = None,
    control: Control | None = None,
    trust: Trust | None = None,
) -> End:
    """Carry out an approval once. Whatever is left over afterwards needs a new one.

    `cache` holds the vulnerability data. Without it the effect stays unknown.
    """
    context = _Context(
        workspace, database, on_progress, credentials or {}, control or Control(), cache, trust
    )
    with _alone(database):
        approved = approvals.valid(workspace, database, approval)
        waiting = {host for _, host in database.open_jobs()}
        for item in approved.items:
            if item.host in waiting:
                raise ChangeError(
                    "It is not known yet how an earlier update of {host} ended.", host=item.host
                )
        if not database.add_entry(approval, BEGIN, "", _now(), {}):
            raise ChangeError("This approval was used already.")
        end = End(state="failed", reason=Text("The app stopped because of an error."))
        try:
            end = _servers(context, approved)
        finally:
            database.add_entry(approval, END, "", _now(), end.model_dump(mode="json"))
        return end


def resume(
    workspace: Workspace,
    database: Database,
    on_progress: Callable[[Progress], None],
    *,
    cache: Path | None = None,
    credentials: Mapping[str, Credentials] | None = None,
    control: Control | None = None,
) -> None:
    """Find out what became of servers that were left when the app was closed.

    Nothing is started, neither another server nor a restart that was approved.
    """
    context = _Context(
        workspace, database, on_progress, credentials or {}, control or Control(), cache
    )
    with _alone(database):
        jobs.resume(
            workspace,
            database,
            lambda status: on_progress(Progress(status.host, "updating", status=status)),
            credentials=context.credentials,
            cancel=context.control.leave,
        )
        for record in protocol.records(database):
            for server in record.servers:
                if context.control.leave.is_set():
                    return
                plan = server.load_plan(database)
                if not server.unfinished or plan is None:
                    continue
                before = server.preflight.before if server.preflight else None
                came_back = None
                if server.reboot_at and not server.rebooted_at:
                    came_back = _wait_for_boot(
                        context, record.approval.id, plan, server.boot, since=server.reboot_at
                    )
                if came_back is None and not context.control.leave.is_set():
                    _follow_up(
                        context,
                        record.approval.id,
                        plan,
                        before,
                        rebooted=server.reboot_at is not None,
                    )


def _servers(context: _Context, approved: Approval) -> End:
    for item in approved.items:
        if context.control.stop.is_set():
            return End(state="cancelled", host=item.host)
        try:
            if end := _server(context, approved.id, item):
                return end
        except HlidError as exc:
            return _failed(item.host, exc)
    return End(state="done")


def _failed(host: str, error: HlidError) -> End:
    params = {key: value if sentences(value) else str(value) for key, value in error.params.items()}
    return End(state="failed", host=host, reason=Text(error.template, **params))


def _server(context: _Context, approval: str, item: ApprovedPlan) -> End | None:
    """One server from the check to the check afterwards. None if the next one may start."""
    workspace, database, control = context.workspace, context.database, context.control
    host, known = item.host, context.credentials.get(item.host)
    context.on_progress(Progress(host, "checking"))
    plan = plans.load(database, item.plan)
    if plan is None:
        raise ChangeError("The plan for {host} does not exist.", host=host)
    # The one from the approval may be a day old.
    fresh = preflight.check(
        workspace, database, plan, credentials=known, cancel=control.stop, trust=context.trust
    )
    if control.stop.is_set():
        return End(state="cancelled", host=host)
    database.add_entry(approval, PREFLIGHT, host, _now(), fresh.model_dump(mode="json"))
    context.on_progress(Progress(host, "checked", preflight=fresh))
    drained = None
    if plan.node and plan.action == "update":
        drained = _drain(context, approval, plan, fresh)
    status = jobs.run(
        workspace,
        database,
        approval,
        host,
        fresh,
        lambda status: context.on_progress(Progress(host, "updating", status=status)),
        credentials=known,
        cancel=control.leave,
    )
    if not status.finished and control.leave.is_set():
        return End(state="left", host=host)
    failure = None
    if status.state != "done":
        failure = End(
            state="failed",
            host=host,
            reason=Text(
                "The change on {host} ended with “{state}”: {reason}",
                host=host,
                state=status.state,
                reason=status.reason or status.exit_code or "?",
            ),
        )
        if status.state not in ("failed", "interrupted"):
            return failure  # nothing was changed, or nobody knows
    found: FollowUp | None = None
    rebooted = item.reboot and failure is None
    if rebooted:
        try:
            found = _reboot(context, approval, plan, fresh)
        except HlidError as exc:
            rebooted, failure = False, _failed(host, exc)
    if found is None and not control.leave.is_set():
        found = _follow_up(context, approval, plan, fresh.before, rebooted=rebooted)
    if failure:
        return failure
    if found is None:
        return End(state="left", host=host)
    if not found.passed:
        # What is unknown only matters here if nothing worse was found.
        failed = [check for check in found.problems if check.result is Result.FAILED]
        texts = {str(check.text): check.text for check in failed or found.problems}
        return End(
            state="failed",
            host=host,
            reason=Text(
                "After the change on {host} not everything is fine: {reason}",
                host=host,
                reason=list(texts.values()),
            ),
        )
    if drained and not control.leave.is_set():
        _back(context, approval, plan, drained, rebooted)
    if plan.unblock and rebooted and not control.leave.is_set():
        _unblock(context, approval, plan)
    return None


def _drain(context: _Context, approval: str, plan: Plan, fresh: Preflight) -> Drained:
    """Empty the node, once it is certain that the approved update is about to start."""
    assert plan.node is not None
    if context.trust is None:
        raise ChangeError("{host} is a node, but the cluster cannot be reached.", host=plan.host)
    # The same verification as at the start of the job. The cluster is changed only after it.
    approvals.plan_for(context.workspace, context.database, approval, plan.host, fresh)
    leave = context.control.leave
    drained = drain.prepare(context.workspace, plan.node, context.trust, leave)
    if not drained.skipped:
        context.on_progress(Progress(plan.host, "draining"))
    # Written before the cordon: if anything stops after it, the node is known as cordoned.
    payload = {"node": plan.node.model_dump(mode="json"), **drained.model_dump(mode="json")}
    context.database.add_entry(approval, CORDONED, plan.host, _now(), payload)
    drain.empty(context.workspace, plan.node, context.trust, drained, leave)
    return drained


def _back(context: _Context, approval: str, plan: Plan, drained: Drained, rebooted: bool) -> None:
    """Uncordon the node and wait for its pods. Until then the next node must not start."""
    assert plan.node is not None and context.trust is not None
    if not drained.skipped:
        context.on_progress(Progress(plan.host, "uncordoning"))
    drain.back(
        context.workspace,
        plan.node,
        context.trust,
        drained,
        context.control.leave,
        rebooted=rebooted,
    )
    context.database.add_entry(approval, UNCORDONED, plan.host, _now(), {})


def _unblock(context: _Context, approval: str, plan: Plan) -> None:
    """Undo blocks that the new kernel makes unnecessary, if it is certain that it does.

    The server is fine either way, so a block that stays does not stop the others.
    """
    host = plan.host
    context.on_progress(Progress(host, "unblocking"))
    reason = Text("It is unknown whether the running kernel is fixed.")
    state = service.states(context.database, [host]).get(host)
    current = None
    if state and state.snapshot.reachable and context.cache:
        current = followup.compare(plan, context.database, state, context.cache)
    if current:
        reason = None
        if still := [
            c.id for module in plan.unblock for c in workarounds.still_open(module, current)
        ]:
            names = ", ".join(dict.fromkeys(still))
            reason = Text("The running kernel is still vulnerable: {names}", names=names)
    modules = module_names(plan.unblock)
    if reason is None:
        request = {"command": "unblock", "modules": modules}
        answer = jobs._ask(context.workspace, host, request, context.credentials.get(host))
        if answer["state"] != "unblocked":
            text = answer.get("reason") or answer["state"]
            reason = Text("The block could not be removed: {reason}", reason=text)
    payload = {
        "done": reason is None,
        "modules": modules,
        "reason": reason and reason.model_dump(mode="json"),
    }
    context.database.add_entry(approval, UNBLOCK, host, _now(), payload)


def _follow_up(
    context: _Context, approval: str, plan: Plan, before: Look | None, *, rebooted: bool
) -> FollowUp | None:
    context.on_progress(Progress(plan.host, "following_up"))
    found = followup.check(
        context.workspace,
        context.database,
        plan,
        before,
        rebooted=rebooted,
        cache=context.cache,
        credentials=context.credentials.get(plan.host),
        cancel=context.control.leave,
    )
    if found:
        _save(context, approval, found)
    return found


def _save(context: _Context, approval: str, found: FollowUp) -> None:
    payload = found.model_dump(mode="json")
    context.database.add_entry(approval, FOLLOW_UP, found.host, _now(), payload)
    context.on_progress(Progress(found.host, "followed_up", follow_up=found))


# --- restarting ---------------------------------------------------------------


def _reboot(context: _Context, approval: str, plan: Plan, fresh: Preflight) -> FollowUp | None:
    """Restart and wait. Returns something only if the server did not come back."""
    if fresh.before is None:
        raise ChangeError("{host} cannot be restarted, its state is unknown.", host=plan.host)
    # The update may have taken longer than the maintenance window.
    rules = policies.for_host(context.workspace, plan.host, _now())
    if rules.locks or not rules.open_at(_now()):
        raise ChangeError(
            "{host} was updated but not restarted, changes are not allowed there any more.",
            host=plan.host,
        )
    boot = fresh.before.boot
    if not context.database.add_entry(approval, REBOOT, plan.host, _now(), {"boot": boot}):
        raise ChangeError("This approval was used already.")
    return _wait_for_boot(context, approval, plan, boot, ask=True)


def _wait_for_boot(
    context: _Context,
    approval: str,
    plan: Plan,
    boot: str,
    *,
    ask: bool = False,
    since: dt.datetime | None = None,
) -> FollowUp | None:
    """Until the server reports another boot. Only with `ask` it is told to restart."""
    request = {"command": "check", "manager": plan.manager}
    if ask:
        # Can be repeated: it does nothing once the server was restarted.
        request = {"command": "reboot", "manager": plan.manager, "boot": boot}
    end = (since or _now()) + dt.timedelta(seconds=BOOT_SECONDS)
    known = context.credentials.get(plan.host)
    while not context.control.leave.is_set():
        context.on_progress(Progress(plan.host, "rebooting"))
        answer = jobs._ask(context.workspace, plan.host, request, known)
        current = answer.get("boot") or (answer.get("running") or {}).get("boot")
        if current and current != boot:
            payload = {"boot": current}
            context.database.add_entry(approval, REBOOTED, plan.host, _now(), payload)
            return None
        reason = answer.get("reason") or answer["state"]
        if ask and answer["state"] in REFUSED:
            raise ChangeError(
                "{host} was updated but could not be restarted: {reason}",
                host=plan.host,
                reason=reason,
            )
        if _now() > end:
            minutes = BOOT_SECONDS // 60
            if answer["state"] in ("rebooting", "checked"):
                text = Text("The server did not restart within {minutes} minutes.", minutes=minutes)
                found = followup.lost(plan, "reboot", text)
            else:
                text = Text(
                    "The server did not come back within {minutes} minutes: {reason}",
                    minutes=minutes,
                    reason=reason,
                )
                found = followup.lost(plan, "reachable", text)
            _save(context, approval, found)
            return found
        context.control.leave.wait(BOOT_POLL_SECONDS)
    return None


# --- one at a time ------------------------------------------------------------


@contextlib.contextmanager
def _alone(database: Database) -> Iterator[None]:
    """One rollout per workspace, even with the app open twice. Ends with the process."""
    path = database.path.with_name(database.path.name + ".rollout")
    with path.open("w") as file:
        path.chmod(0o600)
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ChangeError("Another update is running in this workspace.") from exc
        yield


def running(database: Database) -> bool:
    try:
        with _alone(database):
            return False
    except ChangeError:
        return True


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
