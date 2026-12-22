# SPDX-License-Identifier: Apache-2.0
"""Checks, approval and opening of a merge request, and what became of it.

Everything is written to the protocol, which cannot be changed afterwards. The
app opens the merge request and never merges it. Once somebody has merged it,
the app watches the rollout and checks whether the vulnerabilities are gone.
"""

from __future__ import annotations

import base64
import datetime as dt
import getpass
import uuid
from dataclasses import dataclass

from hlidskjalf_core import gitlab
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change.models import Check, Result
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import service
from hlidskjalf_core.cluster.merge_requests import AccessFor
from hlidskjalf_core.cluster.models import ClusterSnapshot
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.errors import ChangeError, GitLabError, HlidError
from hlidskjalf_core.gitops import plan as plans
from hlidskjalf_core.gitops.models import (
    FollowUp,
    ImagePlan,
    MergeApproval,
    MergeEnd,
    MergePreflight,
    Opened,
    Written,
)
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

APPROVAL, PREFLIGHT = "merge_approval", "merge_preflight"
OPENED, WRITTEN, MERGED = "merge_opened", "merge_written", "merge_merged"
ROLLED_OUT, FOLLOW_UP, END = "merge_rolled_out", "merge_followup", "merge_end"
# Older answers of the cluster are not good enough to start.
FRESH = dt.timedelta(minutes=30)
# After the merge, ArgoCD or Flux have this long to bring the new image.
ROLLOUT = dt.timedelta(hours=2)


def place(cluster: str) -> str:
    """How a cluster is named in the protocol, apart from servers."""
    return f"cluster:{cluster}"


# --- checks ---------------------------------------------------------------------


def preflight(
    workspace: Workspace, database: Database, plan: ImagePlan, access_for: AccessFor
) -> MergePreflight:
    """What speaks against opening the merge request now. Nothing is changed."""
    now = _now()
    listed = cluster_list.load(workspace)
    state = service.states(database, listed).get(plan.cluster)
    snapshot = state.snapshot if state else None
    access = access_for(plan.host)
    found = {
        "cluster": lambda: _cluster(plan, state, now),
        "owner": lambda: _owner(plan, snapshot),
        "rights": lambda: _rights(access),
        "file": lambda: _files(plan, access),
        "branch": lambda: _branch(plan, access),
        "gitops": lambda: _gitops(plan, snapshot),
        "merge_request": lambda: _still_open(plan, access),
    }
    checks = []
    for name in plan.checks:
        try:
            result, text = found[name]()
        except GitLabError as exc:
            result, text = Result.BLOCKED, Text(exc.template, **exc.params)
        checks.append(Check(name=name, result=result, text=text))
    return MergePreflight(plan=plan.id, cluster=plan.cluster, checked_at=now, checks=checks)


def _cluster(plan: ImagePlan, state: service.State | None, now: dt.datetime):
    if state is None or not state.snapshot.reachable:
        return Result.BLOCKED, Text("The cluster did not answer at the last query.")
    if state.snapshot.id and state.snapshot.id != plan.cluster_id:
        return Result.BLOCKED, Text("The context leads to another cluster than at the plan.")
    age = now - state.collected_at
    if age > FRESH:
        minutes = int(age.total_seconds() // 60)
        return Result.BLOCKED, Text("The last answer is {minutes} minutes old.", minutes=minutes)
    return Result.PASSED, Text("The cluster answers.")


def _owner(plan: ImagePlan, snapshot: ClusterSnapshot | None):
    owner = (snapshot.owners or {}).get(plan.app) if snapshot else None
    if owner is None or owner.tool != plan.owner.tool or owner.name != plan.owner.name:
        return Result.BLOCKED, Text("{app} is managed differently than at the plan.", app=plan.app)
    if plan.place not in owner.sources:
        return Result.BLOCKED, Text(
            "{app} comes from another place than at the plan.", app=plan.app
        )
    return Result.PASSED, Text("{tool} deploys it from {repo}.", tool=owner.tool, repo=plan.repo)


def _rights(access: gitlab.Access | None):
    if access is None:
        return Result.BLOCKED, Text("There is no GitLab token for this server.")
    scopes = gitlab.scopes(access)
    if scopes is None:
        return Result.UNKNOWN, Text("GitLab does not say what the token may do.")
    if "api" not in scopes:
        return Result.BLOCKED, Text("The token may only read. A merge request needs the scope api.")
    return Result.PASSED, Text("The token may open merge requests.")


def _files(plan: ImagePlan, access: gitlab.Access | None):
    if access is None:
        return Result.BLOCKED, Text("There is no GitLab token for this server.")
    for edit in plan.files:
        found = gitlab.file(access, plan.project, edit.path, plan.branch)
        if found.get("last_commit_id") != edit.last_commit_id:
            return Result.BLOCKED, Text(
                "{path} has changed since the plan. Please plan again.", path=edit.path
            )
    return Result.PASSED, Text("The files are as at the plan.")


def _branch(plan: ImagePlan, access: gitlab.Access | None):
    if access is None:
        return Result.BLOCKED, Text("There is no GitLab token for this server.")
    if gitlab.branch_exists(access, plan.project, plan.source_branch):
        return Result.BLOCKED, Text("The branch {name} exists already.", name=plan.source_branch)
    return Result.PASSED, Text("The branch {name} is free.", name=plan.source_branch)


def _gitops(plan: ImagePlan, snapshot: ClusterSnapshot | None):
    if snapshot is None:
        return Result.UNKNOWN, Text("The state in {tool} is unknown.", tool=plan.owner.tool)
    for app in snapshot.app_problems:
        if app.tool == plan.owner.tool and app.name == plan.owner.name:
            return Result.WARNING, Text(
                "{tool} shows {name} as {state}. The change may not arrive.",
                tool=app.tool,
                name=app.name,
                state=app.state,
            )
    return Result.PASSED, Text(
        "{tool} has no problem with {name}.", tool=plan.owner.tool, name=plan.owner.name
    )


def _still_open(plan: ImagePlan, access: gitlab.Access | None):
    if access is None or plan.reuse is None:
        return Result.BLOCKED, Text("There is no GitLab token for this server.")
    found = gitlab.merge_request(access, plan.project, plan.reuse.iid)
    if found.get("state") != "opened":
        return Result.BLOCKED, Text("!{iid} is no longer open.", iid=plan.reuse.iid)
    return Result.PASSED, Text("!{iid} is open and is used.", iid=plan.reuse.iid)


# --- approval -------------------------------------------------------------------


def approve(
    workspace: Workspace, database: Database, shown: MergePreflight, *, typed_name: str = ""
) -> MergeApproval:
    config = workspaces.load(workspace.root).config
    now = _now()
    plan = _plan(database, shown.plan)
    if not plan.executable or not shown.allows(plan, now):
        raise ChangeError("The merge request for {app} is not cleared by the checks.", app=plan.app)
    if config.production and typed_name.strip() != config.name:
        raise ChangeError(
            "For a production workspace its name has to be typed: {name}", name=config.name
        )
    approval = MergeApproval(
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


def carry_out(workspace: Workspace, database: Database, name: str, access_for: AccessFor) -> Opened:
    """Open the approved merge request, or take the one that exists. Merging stays with the user."""
    approval = _approval(workspace, database, name)
    where = place(approval.cluster)
    if database.entry(name, OPENED, where) or database.entry(name, END, where):
        raise ChangeError("This approval was used already.")
    plan = _plan(database, approval.plan)
    checked = preflight(workspace, database, plan, access_for)
    database.add_entry(name, PREFLIGHT, where, checked.checked_at, checked.model_dump(mode="json"))
    if not checked.allows(plan, _now()):
        reasons = [check.text for check in checked.blocked] or [Text("The checks are outdated.")]
        raise _end(database, name, where, Text("Blocked by the checks: {reason}", reason=reasons))
    if added := checked.added_since(approval.preflight):
        reason = Text(
            "The checks found something that was not in the approval: {reason}",
            reason=[check.text for check in added],
        )
        raise _end(database, name, where, reason)
    access = access_for(plan.host)
    assert access is not None  # the checks need it
    if plan.reuse:
        opened = Opened(iid=plan.reuse.iid, url=plan.reuse.url, branch="", reused=True)
        database.add_entry(name, OPENED, where, _now(), opened.model_dump(mode="json"))
        return opened
    try:
        opened = _open(plan, access, approval)
    except GitLabError as exc:
        raise _end(database, name, where, Text(exc.template, **exc.params)) from None
    database.add_entry(name, OPENED, where, _now(), opened.model_dump(mode="json"))
    written = _written(plan, access, opened)
    database.add_entry(name, WRITTEN, where, _now(), written.model_dump(mode="json"))
    if not written.as_planned:
        raise _end(database, name, where, written.reason)
    return opened


def _open(plan: ImagePlan, access: gitlab.Access, approval: MergeApproval) -> Opened:
    actions = []
    for edit in plan.files:
        found = gitlab.file(access, plan.project, edit.path, plan.branch)
        lines = base64.b64decode(found["content"]).decode().splitlines(keepends=True)
        for change in edit.edits:
            if lines[change.line - 1] != change.old:
                raise GitLabError(
                    "{path} has changed since the plan. Please plan again.", path=edit.path
                )
            lines[change.line - 1] = change.new
        actions.append(
            {
                "action": "update",
                "file_path": edit.path,
                "content": "".join(lines),
                "last_commit_id": edit.last_commit_id,
            }
        )
    tag = plan.target.rsplit(":", 1)[1]
    title = f"Update {plan.image.rsplit(':', 1)[0]} to {tag} in {plan.app}"
    gitlab.commit(
        access,
        plan.project,
        {
            "branch": plan.source_branch,
            "start_branch": plan.branch,
            "commit_message": f"{title}\n\nPlanned and approved in Hlidskjalf by {approval.user}.",
            "actions": actions,
        },
    )
    fixed = ", ".join(entry.id for entry in plan.fixed[:30]) or "-"
    found = gitlab.open_merge_request(
        access,
        plan.project,
        {
            "source_branch": plan.source_branch,
            "target_branch": plan.branch,
            "title": title,
            "description": (
                f"Image `{plan.image}` → `{plan.target}` for `{plan.app}` "
                f"in cluster {plan.cluster}.\n\nFixes: {fixed}\n\n"
                f"Planned and approved in Hlidskjalf by {approval.user}. "
                "Hlidskjalf does not merge it."
            ),
            "remove_source_branch": True,
        },
    )
    return Opened(
        iid=int(found["iid"]), url=str(found.get("web_url", "")), branch=plan.source_branch
    )


def _written(plan: ImagePlan, access: gitlab.Access, opened: Opened) -> Written:
    """Read back what the merge request changes: exactly the planned lines, nothing else."""
    try:
        changed = gitlab.changes(access, plan.project, opened.iid)
    except GitLabError as exc:
        return Written(as_planned=False, files=[], reason=Text(exc.template, **exc.params))
    files = sorted(item.get("new_path", "") for item in changed)
    expected = {edit.path: edit for edit in plan.files}
    if files != sorted(expected):
        return Written(
            as_planned=False,
            files=files,
            reason=Text(
                "The merge request changes other files than planned: {names}",
                names=", ".join(files),
            ),
        )
    for item in changed:
        edit = expected[item["new_path"]]
        removed, added = _lines(item.get("diff", ""))
        if removed != [e.old.rstrip("\n") for e in edit.edits] or added != [
            e.new.rstrip("\n") for e in edit.edits
        ]:
            return Written(
                as_planned=False,
                files=files,
                reason=Text(
                    "The merge request changes other lines than planned in {path}.", path=edit.path
                ),
            )
    return Written(as_planned=True, files=files)


def _lines(diff: str) -> tuple[list[str], list[str]]:
    removed, added = [], []
    for line in diff.splitlines():
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
    return removed, added


# --- what became of it ----------------------------------------------------------


@dataclass
class MergeRecord:
    approval: MergeApproval
    preflight: MergePreflight | None = None
    opened: Opened | None = None
    opened_at: dt.datetime | None = None
    written: Written | None = None
    merged_at: dt.datetime | None = None
    rolled_out_at: dt.datetime | None = None
    follow_up: FollowUp | None = None
    end: MergeEnd | None = None
    ended_at: dt.datetime | None = None


def records(database: Database) -> list[MergeRecord]:
    """All approved merge requests, newest first."""
    return [found for name in database.approvals() if (found := record(database, name))]


def record(database: Database, name: str) -> MergeRecord | None:
    found: MergeRecord | None = None
    for kind, _, moment, payload in database.entries(name):
        if kind == APPROVAL:
            found = MergeRecord(MergeApproval.model_validate(payload))
        elif found is None:
            return None
        elif kind == PREFLIGHT:
            found.preflight = MergePreflight.model_validate(payload)
        elif kind == OPENED:
            found.opened, found.opened_at = Opened.model_validate(payload), moment
        elif kind == WRITTEN:
            found.written = Written.model_validate(payload)
        elif kind == MERGED:
            found.merged_at = moment
        elif kind == ROLLED_OUT:
            found.rolled_out_at = moment
        elif kind == FOLLOW_UP:
            found.follow_up = FollowUp.model_validate(payload)
        elif kind == END:
            found.end, found.ended_at = MergeEnd.model_validate(payload), moment
    return found


def waiting(database: Database) -> bool:
    """Whether a new image runs and waits to be checked for vulnerabilities."""
    return any(
        entry.rolled_out_at and not entry.follow_up and not entry.end for entry in records(database)
    )


def follow(workspace: Workspace, database: Database, access_for: AccessFor) -> list[str]:
    """Take every open merge request one step further, as far as it went. Returns those changed."""
    changed: list[str] = []
    pending = [entry for entry in records(database) if entry.opened and not entry.end]
    if not pending:
        return changed
    try:
        listed = cluster_list.load(workspace)
    except HlidError:
        listed = []  # reported where the clusters are shown; the merge requests are still asked
    states = service.states(database, listed)
    for entry in pending:
        plan = _plan(database, entry.approval.plan)
        name = entry.approval.id
        before = len(database.entries(name))
        try:
            _step(database, entry, plan, access_for, states.get(plan.cluster))
        except GitLabError:
            continue  # asked again at the next round
        if len(database.entries(name)) != before:
            changed.append(name)
    return changed


def _step(
    database: Database,
    entry: MergeRecord,
    plan: ImagePlan,
    access_for: AccessFor,
    state: service.State | None,
) -> None:
    name, where, now = entry.approval.id, place(plan.cluster), _now()
    if entry.merged_at is None:
        access = access_for(plan.host)
        if access is None:
            return
        found = gitlab.merge_request(access, plan.project, entry.opened.iid)
        if found.get("state") == "merged":
            sha = found.get("merge_commit_sha") or found.get("sha") or ""
            database.add_entry(name, MERGED, where, now, {"sha": sha})
            entry.merged_at = now
        elif found.get("state") == "closed":
            database.add_entry(
                name, END, where, now, MergeEnd(state="closed").model_dump(mode="json")
            )
            return
        else:
            return
    if entry.rolled_out_at is None:
        if state and state.collected_at >= entry.merged_at and _running(plan, state.snapshot):
            database.add_entry(name, ROLLED_OUT, where, state.collected_at, {"image": plan.target})
            entry.rolled_out_at = state.collected_at
        elif now - entry.merged_at > ROLLOUT:
            reason = Text("{image} did not run two hours after the merge.", image=plan.target)
            _end(database, name, where, reason)
            return
        else:
            return
    stored = database.latest_snapshot(plan.cluster, cve.CLUSTER_CVES)
    if stored is None or stored[0] < entry.rolled_out_at:
        return
    report = Report.model_validate(stored[1])
    if any(gap.params.get("image") == plan.target for gap in report.gaps):
        return  # not examined yet
    # A vulnerability counts per package, as in the plan: fixed in one, it may stay in another.
    present = {f"{f.id} ({f.package})" for f in report.findings if f.image == plan.target}
    planned = {f"{v.id} ({v.package})" for v in plan.fixed}
    known = planned | {f"{v.id} ({v.package})" for v in plan.remaining}
    follow_up = FollowUp(
        checked_at=stored[0],
        gone=sorted(planned - present),
        still=sorted(planned & present),
        added=sorted(present - known),
    )
    database.add_entry(name, FOLLOW_UP, where, now, follow_up.model_dump(mode="json"))
    if follow_up.passed:
        end = MergeEnd(state="done")
    else:
        reason = Text("Still present: {names}", names=", ".join(follow_up.still))
        end = MergeEnd(state="failed", reason=reason)
    database.add_entry(name, END, where, now, end.model_dump(mode="json"))


def _running(plan: ImagePlan, snapshot: ClusterSnapshot) -> bool:
    """The new image runs in the application, and the old one no longer does."""
    used = {
        image.name
        for image in snapshot.images or ()
        if plan.app in image.apps and not image.problem
    }
    return plan.target in used and plan.image not in used


# --- helpers --------------------------------------------------------------------


def _approval(workspace: Workspace, database: Database, name: str) -> MergeApproval:
    config = workspaces.load(workspace.root).config
    stored = database.entry(name, APPROVAL, _place_of(database, name))
    approval = MergeApproval.model_validate(stored) if stored else None
    if approval is None or approval.workspace != str(config.id):
        raise ChangeError("There is no approval for this.")
    if config.production and not approval.production:
        raise ChangeError("The workspace is a production workspace since the approval.")
    if not approval.in_time(_now()):
        raise ChangeError("The approval has expired, it is valid for 24 hours.")
    return approval


def _place_of(database: Database, name: str) -> str:
    return next((host for kind, host, _, _ in database.entries(name) if kind == APPROVAL), "")


def _plan(database: Database, name: str) -> ImagePlan:
    found = plans.load(database, name)
    if found is None:
        raise ChangeError("The plan does not exist.")
    return found


def _end(database: Database, name: str, where: str, reason: Text | None) -> ChangeError:
    end = MergeEnd(state="failed", reason=reason)
    database.add_entry(name, END, where, _now(), end.model_dump(mode="json"))
    if reason is None:
        return ChangeError("The merge request could not be opened.")
    return ChangeError(reason.template, **reason.params)


def _user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "?"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
