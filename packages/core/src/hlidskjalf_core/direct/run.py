# SPDX-License-Identifier: Apache-2.0
"""Checks, approval and the change directly in the cluster, and the wait for the rollout.

Right before the change the dry run is repeated. If its diff differs from the
approved one, nothing starts. A kubectl patch also carries the resourceVersion
it was worked out against, so a change in between makes the cluster refuse it.
The first problem in the rollout stops the waiting. Nothing is undone: the old
version keeps running beside the new pods that do not get ready.
"""

from __future__ import annotations

import datetime as dt
import getpass
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change import policies
from hlidskjalf_core.change.models import Check, Result
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import service
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.cluster.command import Cancelled
from hlidskjalf_core.cluster.kubectl import Writer
from hlidskjalf_core.direct import manifests
from hlidskjalf_core.direct import plan as plans
from hlidskjalf_core.direct.models import (
    HELM,
    IMAGE,
    Applied,
    DirectApproval,
    DirectEnd,
    DirectPlan,
    Rollout,
    Workload,
)
from hlidskjalf_core.errors import ChangeError, ClusterError, HlidError
from hlidskjalf_core.gitops import run as gitops_run
from hlidskjalf_core.gitops.models import MergePreflight
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

APPROVAL, PREFLIGHT = "direct_approval", "direct_preflight"
STARTED, APPLIED, ROLLOUT, END = "direct_started", "direct_applied", "direct_rollout", "direct_end"
# How long the workloads have to roll out, and how often they are asked.
WAIT = dt.timedelta(minutes=10)
POLL = 5.0
# Waiting reasons of a container that a rollout does not get over by itself.
STUCK = (
    "ImagePullBackOff",
    "ErrImageNeverPull",
    "InvalidImageName",
    "CrashLoopBackOff",
    "CreateContainerConfigError",
    "CreateContainerError",
)
# Changes that run now in this process. Their follow-up is left to them.
_running: set[str] = set()
_lock = threading.Lock()

place = gitops_run.place


# --- checks ---------------------------------------------------------------------


def preflight(
    workspace: Workspace,
    database: Database,
    trust: Trust,
    plan: DirectPlan,
    cancel: threading.Event | None = None,
) -> MergePreflight:
    """What speaks against the change now. The dry run is repeated, nothing is changed."""
    now = _now()
    listed = cluster_list.load(workspace)
    entry = next((each for each in listed if each.name == plan.cluster), None)
    state = service.states(database, listed).get(plan.cluster)
    snapshot = state.snapshot if state else None
    writer = plans.writer_for(workspace, entry, trust, cancel) if entry else None
    try:
        rules: policies.HostPolicies | HlidError = policies.for_host(workspace, plan.cluster, now)
    except HlidError as exc:
        rules = exc
    found: dict[str, Callable[[], tuple[Result, Text]]] = {
        "cluster": lambda: gitops_run._cluster(plan, state, now),  # type: ignore[arg-type]
        "owner": lambda: _owner(plan, snapshot),
        "policies": lambda: _locked(rules),
        "window": lambda: _window(rules, now),
        "rights": lambda: _rights(plan, _need(writer)),
        "state": lambda: _state(plan, _need(writer)),
        "diff": lambda: _diff(plan, _need(writer)),
    }
    checks = []
    for name in plan.checks:
        try:
            result, text = found[name]()
        except ClusterError as exc:
            result, text = Result.BLOCKED, Text(exc.template, **exc.params)
        checks.append(Check(name=name, result=result, text=text))
    return MergePreflight(plan=plan.id, cluster=plan.cluster, checked_at=now, checks=checks)


def _need(writer: Writer | None) -> Writer:
    if writer is None:
        raise ClusterError("The cluster is no longer in the list.", kind="absent")
    return writer


def _owner(plan: DirectPlan, snapshot):
    owner = (snapshot.owners or {}).get(plan.app) if snapshot else None
    if owner is None or owner.tool != plan.owner.tool or owner.name != plan.owner.name:
        return Result.BLOCKED, Text("{app} is managed differently than at the plan.", app=plan.app)
    if plan.way == HELM:
        return Result.PASSED, Text("Helm manages it as release {name}.", name=plan.release)
    return Result.PASSED, Text("No tool manages {app}.", app=plan.app)


def _locked(rules: policies.HostPolicies | HlidError):
    if isinstance(rules, HlidError):
        return Result.BLOCKED, Text(rules.template, **rules.params)
    for lock in rules.locks:
        return Result.BLOCKED, Text("The cluster is locked: {reason}", reason=lock.reason)
    return Result.PASSED, Text("The cluster is not locked.")


def _window(rules: policies.HostPolicies | HlidError, now: dt.datetime):
    if isinstance(rules, HlidError):
        return Result.UNKNOWN, Text("policies.yaml cannot be read.")
    if not rules.windows:
        return Result.PASSED, Text("There is no maintenance window for this cluster.")
    if rules.open_at(now):
        return Result.PASSED, Text("The maintenance window is open.")
    names = "; ".join(str(window) for window in rules.windows)
    return (
        Result.BLOCKED,
        Text("Changes are only allowed in the maintenance window: {names}", names=names),
    )


def _rights(plan: DirectPlan, writer: Writer):
    namespace = plan.namespace
    wanted = [("patch", plans.RESOURCES[w.kind]) for w in plan.workloads]
    if plan.way == HELM:
        # Helm writes every object of the release, and keeps the new revision in a secret.
        kinds = {line.split()[0][2:] for line in plan.diff.splitlines() if line.startswith("+++ ")}
        wanted = [("patch", kind.lower()) for kind in sorted(kinds)]
        wanted += [("get", "secrets"), ("create", "secrets"), ("update", "secrets")]
    missing = [f"{verb} {what}" for verb, what in wanted if not writer.can(verb, what, namespace)]
    if missing:
        return Result.BLOCKED, Text(
            "Permissions are missing in {namespace}: {names}",
            namespace=namespace,
            names=", ".join(missing),
        )
    return Result.PASSED, Text("The permissions in {namespace} suffice.", namespace=namespace)


def _state(plan: DirectPlan, writer: Writer):
    for workload in plan.workloads:
        item = _object(writer, workload)
        if item is None:
            return Result.BLOCKED, Text("{name} no longer exists.", name=str(workload))
        ready, state, _ = _progress(workload, item)
        if not ready:
            return Result.WARNING, Text(
                "{name} is not fully available right now: {state}", name=str(workload), state=state
            )
    return Result.PASSED, Text("All affected workloads are available.")


def _diff(plan: DirectPlan, writer: Writer):
    if again(plan, writer) != plan.diff:
        return Result.BLOCKED, Text("The dry run now gives another diff than the plan.")
    return Result.PASSED, Text("The dry run gives the same diff as the plan.")


def again(plan: DirectPlan, writer: Writer) -> str:
    """The diff of the dry run as it is now."""
    if plan.way == HELM:
        before, after, _ = plans.dry_run_helm(plan, writer)
        return manifests.diff(before[0], after[0])
    assert plan.workload is not None
    item = _object(writer, plan.workload)
    if item is None:
        raise ClusterError("{name} no longer exists.", kind="absent", name=str(plan.workload))
    return plans.dry_run_kubectl(plan, writer, item)


# --- approval -------------------------------------------------------------------


def approve(
    workspace: Workspace, database: Database, shown: MergePreflight, *, typed_name: str = ""
) -> DirectApproval:
    config = workspaces.load(workspace.root).config
    now = _now()
    plan = _plan(database, shown.plan)
    if not plan.executable or not shown.allows(plan, now):  # type: ignore[arg-type]
        raise ChangeError("The change of {app} is not cleared by the checks.", app=plan.app)
    if config.production and typed_name.strip() != config.name:
        raise ChangeError(
            "For a production workspace its name has to be typed: {name}", name=config.name
        )
    approval = DirectApproval(
        id=uuid.uuid4().hex,
        workspace=str(config.id),
        name=config.name,
        production=config.production,
        user=_user(),
        approved_at=now,
        plan=plan.id,
        cluster=plan.cluster,
        preflight=shown,
    )
    database.add_entry(
        approval.id, APPROVAL, place(plan.cluster), now, approval.model_dump(mode="json")
    )
    return approval


# --- carrying it out ------------------------------------------------------------


def carry_out(
    workspace: Workspace,
    database: Database,
    trust: Trust,
    name: str,
    cancel: threading.Event | None = None,
    wait: dt.timedelta = WAIT,
) -> DirectEnd:
    """Make the approved change, wait for the rollout and check the result."""
    cancel = cancel or threading.Event()
    with _lock:
        if name in _running:
            raise ChangeError("This approval was used already.")
        _running.add(name)
    try:
        return _carry_out(workspace, database, trust, name, cancel, wait)
    finally:
        with _lock:
            _running.discard(name)


def _carry_out(
    workspace: Workspace,
    database: Database,
    trust: Trust,
    name: str,
    cancel: threading.Event,
    wait: dt.timedelta,
) -> DirectEnd:
    approval = _approval(workspace, database, name)
    where = place(approval.cluster)
    if database.entry(name, STARTED, where) or database.entry(name, END, where):
        raise ChangeError("This approval was used already.")
    plan = _plan(database, approval.plan)
    checked = preflight(workspace, database, trust, plan, cancel)
    database.add_entry(name, PREFLIGHT, where, checked.checked_at, checked.model_dump(mode="json"))
    if not checked.allows(plan, _now()):  # type: ignore[arg-type]
        reasons = [check.text for check in checked.blocked] or [Text("The checks are outdated.")]
        return _end(
            database, name, where, "failed", Text("Blocked by the checks: {reason}", reason=reasons)
        )
    if added := checked.added_since(approval.preflight):
        reason = Text(
            "The checks found something that was not in the approval: {reason}",
            reason=[check.text for check in added],
        )
        return _end(database, name, where, "failed", reason)
    entry = next(e for e in cluster_list.load(workspace) if e.name == plan.cluster)
    writer = plans.writer_for(workspace, entry, trust, cancel)
    started = _now()
    database.add_entry(name, STARTED, where, started, {})
    try:
        applied = _apply(plan, writer)
    except Cancelled:
        return _end(database, name, where, "cancelled", Text("Cancelled before the change."))
    except ClusterError as exc:
        return _end(database, name, where, "failed", Text(exc.template, **exc.params))
    database.add_entry(name, APPLIED, where, _now(), applied.model_dump(mode="json"))
    return _watch(database, name, where, plan, writer, started, wait, cancel)


def _apply(plan: DirectPlan, writer: Writer) -> Applied:
    """Repeat the dry run, and only if its diff is the approved one, change the cluster."""
    if plan.way == HELM:
        if again(plan, writer) != plan.diff:
            raise ClusterError("The dry run now gives another diff than the plan.", kind="changed")
        answer = plans._json(
            writer.helm(*plans.upgrade_arguments(plan), "--output", "json", seconds=330)
        )
        return Applied(revision=int(answer.get("version") or 0))
    assert plan.workload is not None
    item = _object(writer, plan.workload)
    if item is None or plans.dry_run_kubectl(plan, writer, item) != plan.diff:
        raise ClusterError("The dry run now gives another diff than the plan.", kind="changed")
    # Valid only for the object as it was just checked.
    writer.patch(
        plans.RESOURCES[plan.workload.kind],
        plan.workload.namespace,
        plan.workload.name,
        plans.with_version(plan.patch, item),
        dry_run=False,
    )
    return Applied()


def _watch(
    database: Database,
    name: str,
    where: str,
    plan: DirectPlan,
    writer: Writer,
    started: dt.datetime,
    wait: dt.timedelta,
    cancel: threading.Event,
) -> DirectEnd:
    deadline = time.monotonic() + wait.total_seconds()
    while True:
        try:
            rollout = check_rollout(plan, writer, started)
        except Cancelled:
            rollout = None
        except ClusterError as exc:
            rollout = Rollout(ready=False, problem=Text(exc.template, **exc.params))
        if rollout is None or cancel.is_set():
            return _end(
                database,
                name,
                where,
                "cancelled",
                Text("Cancelled while waiting. The rollout goes on in the cluster."),
            )
        if rollout.ready or rollout.problem:
            break
        if time.monotonic() > deadline:
            minutes = int(wait.total_seconds() // 60)
            rollout.problem = Text(
                "The rollout did not finish within {minutes} minutes.", minutes=minutes
            )
            break
        cancel.wait(POLL)
    database.add_entry(name, ROLLOUT, where, _now(), rollout.model_dump(mode="json"))
    if rollout.problem:
        return _end(database, name, where, "failed", rollout.problem)
    return _end(database, name, where, "done", None)


def check_rollout(plan: DirectPlan, writer: Writer, started: dt.datetime) -> Rollout:
    """How far the rollout is. A pod that is stuck since the change is a problem at once."""
    states, ready = [], True
    for workload in plan.workloads:
        item = _object(writer, workload)
        if item is None:
            return Rollout(
                ready=False, problem=Text("{name} no longer exists.", name=str(workload))
            )
        done, state, problem = _progress(workload, item)
        states.append(Text("{name}: {state}", name=str(workload), state=state))
        if problem:
            return Rollout(ready=False, states=states, problem=problem)
        if stuck := _stuck(writer, workload, item, started):
            return Rollout(
                ready=False,
                states=states,
                problem=Text(
                    "{pod}: {reason}. The old version keeps running: {state}",
                    pod=stuck[0],
                    reason=stuck[1],
                    state=state,
                ),
            )
        if done and plan.change == IMAGE and not _runs(writer, workload, item, plan):
            done = False
        ready = ready and done
    return Rollout(ready=ready, states=states)


def _object(writer: Writer, workload: Workload) -> dict[str, Any] | None:
    found = writer.get(
        plans.RESOURCES[workload.kind],
        "--namespace",
        workload.namespace,
        "--field-selector",
        f"metadata.name={workload.name}",
    )
    items = found.get("items") or []
    return items[0] if items else None


def _progress(workload: Workload, item: dict[str, Any]) -> tuple[bool, Text, Text | None]:
    """Whether the workload is through, as a short state, and a problem the cluster reports."""
    spec, status = item.get("spec") or {}, item.get("status") or {}
    seen = status.get("observedGeneration", 0) >= item["metadata"].get("generation", 0)
    if workload.kind == "DaemonSet":
        wanted = status.get("desiredNumberScheduled", 0)
        updated = status.get("updatedNumberScheduled", 0)
        available = status.get("numberAvailable", 0)
        done = seen and updated == wanted and available == wanted
    else:
        wanted = spec.get("replicas", 1)
        updated = status.get("updatedReplicas", 0)
        available = status.get(
            "availableReplicas" if workload.kind == "Deployment" else "readyReplicas", 0
        )
        done = seen and updated == wanted and available == wanted
        if workload.kind == "Deployment":
            done = done and status.get("replicas", 0) == wanted
        else:
            done = done and status.get("currentRevision") == status.get("updateRevision")
    state = Text(
        "{updated} of {wanted} updated, {available} available",
        updated=updated,
        wanted=wanted,
        available=available,
    )
    for condition in status.get("conditions") or ():
        if condition.get("reason") == "ProgressDeadlineExceeded":
            return (
                False,
                state,
                Text(
                    "{name} makes no progress: {reason}",
                    name=str(workload),
                    reason=condition.get("message", ""),
                ),
            )
    return done, state, None


def _pods(writer: Writer, workload: Workload, item: dict[str, Any]) -> list[dict[str, Any]]:
    labels = ((item.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
    if not labels:
        return []
    selector = ",".join(f"{key}={value}" for key, value in sorted(labels.items()))
    return writer.get("pods", "--namespace", workload.namespace, "--selector", selector)["items"]


def _stuck(
    writer: Writer, workload: Workload, item: dict[str, Any], started: dt.datetime
) -> tuple[str, str] | None:
    for pod in _pods(writer, workload, item):
        created = dt.datetime.fromisoformat(pod["metadata"]["creationTimestamp"])
        if created < started - dt.timedelta(seconds=5):
            continue
        status = pod.get("status") or {}
        for container in [
            *status.get("initContainerStatuses", []),
            *status.get("containerStatuses", []),
        ]:
            waiting = (container.get("state") or {}).get("waiting") or {}
            if waiting.get("reason") in STUCK:
                return pod["metadata"]["name"], str(waiting["reason"])
    return None


def _runs(writer: Writer, workload: Workload, item: dict[str, Any], plan: DirectPlan) -> bool:
    """The new image runs in every pod, and the old one in none."""
    images = set()
    for pod in _pods(writer, workload, item):
        if pod["metadata"].get("deletionTimestamp"):
            continue
        spec = pod.get("spec") or {}
        images |= {
            c.get("image") for c in [*spec.get("initContainers", []), *spec.get("containers", [])]
        }
    return plan.target in images and plan.image not in images


# --- what became of it ----------------------------------------------------------


@dataclass
class DirectRecord:
    approval: DirectApproval
    preflight: MergePreflight | None = None
    started_at: dt.datetime | None = None
    applied: Applied | None = None
    applied_at: dt.datetime | None = None
    rollout: Rollout | None = None
    end: DirectEnd | None = None
    ended_at: dt.datetime | None = None


def records(database: Database) -> list[DirectRecord]:
    """All approved direct changes, newest first."""
    return [found for name in database.approvals() if (found := record(database, name))]


def record(database: Database, name: str) -> DirectRecord | None:
    found: DirectRecord | None = None
    for kind, _, moment, payload in database.entries(name):
        if kind == APPROVAL:
            found = DirectRecord(DirectApproval.model_validate(payload))
        elif found is None:
            return None
        elif kind == PREFLIGHT:
            found.preflight = MergePreflight.model_validate(payload)
        elif kind == STARTED:
            found.started_at = moment
        elif kind == APPLIED:
            found.applied, found.applied_at = Applied.model_validate(payload), moment
        elif kind == ROLLOUT:
            found.rollout = Rollout.model_validate(payload)
        elif kind == END:
            found.end, found.ended_at = DirectEnd.model_validate(payload), moment
    return found


def follow(workspace: Workspace, database: Database, trust: Trust) -> list[str]:
    """Finish what an ended app left open. Returns the approvals that changed."""
    changed: list[str] = []
    for entry in records(database):
        name = entry.approval.id
        with _lock:
            if entry.end or entry.started_at is None or name in _running:
                continue
        where = place(entry.approval.cluster)
        if entry.applied is None:
            _end(
                database,
                name,
                where,
                "failed",
                Text("The app ended while sending the change. Whether it arrived is not known."),
            )
            changed.append(name)
            continue
        plan = _plan(database, entry.approval.plan)
        listed = cluster_list.load(workspace)
        cluster = next((e for e in listed if e.name == plan.cluster), None)
        if cluster is None:
            continue
        try:
            rollout = check_rollout(
                plan, plans.writer_for(workspace, cluster, trust), entry.started_at
            )
        except ClusterError:
            continue  # asked again at the next round
        if not rollout.ready and not rollout.problem:
            if _now() - entry.started_at <= WAIT:
                continue
            rollout.problem = Text(
                "The rollout did not finish within {minutes} minutes.",
                minutes=int(WAIT.total_seconds() // 60),
            )
        database.add_entry(name, ROLLOUT, where, _now(), rollout.model_dump(mode="json"))
        _end(database, name, where, "failed" if rollout.problem else "done", rollout.problem)
        changed.append(name)
    return changed


# --- helpers --------------------------------------------------------------------


def _plan(database: Database, name: str) -> DirectPlan:
    plan = plans.load(database, name)
    if plan is None:
        raise ChangeError("The plan does not exist.")
    return plan


def _approval(workspace: Workspace, database: Database, name: str) -> DirectApproval:
    config = workspaces.load(workspace.root).config
    stored = database.entry(name, APPROVAL, _where(database, name))
    approval = DirectApproval.model_validate(stored) if stored else None
    if approval is None or approval.workspace != str(config.id):
        raise ChangeError("There is no approval for this.")
    if config.production and not approval.production:
        raise ChangeError("The workspace is a production workspace since the approval.")
    if not approval.in_time(_now()):
        raise ChangeError("The approval has expired, it is valid for 24 hours.")
    return approval


def _where(database: Database, name: str) -> str:
    return next((host for kind, host, _, _ in database.entries(name) if kind == APPROVAL), "")


def _end(database: Database, name: str, where: str, state: str, reason: Text | None) -> DirectEnd:
    end = DirectEnd(state=state, reason=reason)  # type: ignore[arg-type]
    database.add_entry(name, END, where, _now(), end.model_dump(mode="json"))
    return end


def _user() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "?"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
