# SPDX-License-Identifier: Apache-2.0
"""Plans a new image version for an application that comes from Git.

The plan only touches lines that name the image after "image:", in the YAML
files below the path the application is deployed from. Anything else, such as
Kustomize or Helm values, leaves the plan without changes and says why.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import difflib
import re
import uuid
from collections.abc import Callable
from pathlib import Path

from hlidskjalf_core import gitlab
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import owners as tools
from hlidskjalf_core.cluster import service
from hlidskjalf_core.cluster.merge_requests import AccessFor, _path
from hlidskjalf_core.cluster.models import ClusterSnapshot, MergeRequest, Owner, Place
from hlidskjalf_core.cluster.owners import normalized
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Gap, Report
from hlidskjalf_core.cve.trivy import Login
from hlidskjalf_core.errors import CveError, GitLabError
from hlidskjalf_core.gitops.models import Edit, FileEdit, ImagePlan, Reuse, Vulnerability
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

_TAG = re.compile(r"[\w][\w.-]{0,127}")
_YAML = (".yaml", ".yml")
_DEFAULT = ("", "HEAD")


def make(
    workspace: Workspace,
    database: Database,
    *,
    cluster: str,
    app: str,
    image: str,
    tag: str,
    gitlab_access: AccessFor,
    examine: Callable[[str, str], Report] | None = None,
) -> ImagePlan:
    """Work out the plan and keep it. Nothing in Git or in the cluster changes here.

    `examine` checks the new image for vulnerabilities: name and platform in, report out.
    """
    listed = cluster_list.load(workspace)
    entry = next((each for each in listed if each.name == cluster), None)
    states = service.states(database, listed)
    if entry is None or cluster not in states:
        raise GitLabError("The cluster {name} was not queried yet.", name=cluster)
    snapshot = states[cluster].snapshot
    owner = (snapshot.owners or {}).get(app) or Owner()
    place = _git(owner) or Place()
    plan = ImagePlan(
        id=uuid.uuid4().hex,
        cluster=cluster,
        cluster_id=entry.id,
        created_at=dt.datetime.now(dt.UTC),
        app=app,
        owner=owner,
        place=place,
        image=image,
        target=image,
        platform=_platform(snapshot, image),
        repo=normalized(place.repo) if place.repo else "",
    )
    plan.problem = _work_out(plan, tag, gitlab_access, snapshot)
    if plan.problem is None:
        plan.clusters = _others(database, listed, plan)
        plan.reuse = _reuse(snapshot, plan)
        if examine:
            _compare(plan, database, examine)
    database.add_cluster_plan(plan.id, cluster, plan.created_at, plan.model_dump(mode="json"))
    return plan


def load(database: Database, name: str) -> ImagePlan | None:
    stored = database.cluster_plan(name)
    return ImagePlan.model_validate(stored) if stored else None


def target_of(image: str, tag: str) -> str:
    """The image with another tag. Raises ValueError for a digest or an invalid tag."""
    if "@" in image:
        raise ValueError("digest")
    if not _TAG.fullmatch(tag):
        raise ValueError("tag")
    name = image.rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else image
    return f"{name}:{tag}"


def _git(owner: Owner) -> Place | None:
    if owner.tool not in (tools.ARGO, tools.FLUX):
        return None
    return next((place for place in owner.sources if place.kind == "git" and place.repo), None)


def _platform(snapshot: ClusterSnapshot, image: str) -> str:
    return next((each.platform for each in snapshot.images or () if each.name == image), "")


def _work_out(
    plan: ImagePlan, tag: str, access_for: AccessFor, snapshot: ClusterSnapshot
) -> Text | None:
    if not snapshot.reachable:
        return Text("The cluster did not answer at the last query.")
    if plan.owner.tool not in (tools.ARGO, tools.FLUX):
        return Text("Only applications that ArgoCD or Flux deploy from Git get a merge request.")
    if not plan.repo:
        return Text(
            "{owner} does not deploy {app} from a Git repository.",
            owner=plan.owner.tool,
            app=plan.app,
        )
    if not any(plan.image == each.name for each in snapshot.images or ()):
        return Text("{image} does not run in {app}.", image=plan.image, app=plan.app)
    try:
        plan.target = target_of(plan.image, tag)
    except ValueError as exc:
        if str(exc) == "digest":
            return Text("The image is pinned by its digest. Such a change cannot be planned yet.")
        return Text("{tag} is not a valid tag.", tag=tag)
    if plan.target == plan.image:
        return Text("The image already has this tag.")
    access = access_for(plan.host)
    if access is None:
        return Text("There is no GitLab access for {host}.", host=plan.host)
    try:
        plan.branch = plan.place.revision
        if plan.branch in _DEFAULT:
            plan.branch = gitlab.project(access, plan.project).get("default_branch", "")
        return _find(plan, access)
    except GitLabError as exc:
        return Text(exc.template, **exc.params)


def _find(plan: ImagePlan, access: gitlab.Access) -> Text | None:
    folder = _path(plan.place.path)
    listed = gitlab.tree(access, plan.project, folder, plan.branch)
    names = [entry["path"] for entry in listed if entry.get("type") == "blob"]
    pattern = _line(plan.image)
    diffs = []
    for name in sorted(n for n in names if n.endswith(_YAML)):
        found = gitlab.file(access, plan.project, name, plan.branch)
        try:
            text = base64.b64decode(found["content"]).decode()
        except (binascii.Error, UnicodeDecodeError, KeyError):
            continue
        lines = text.splitlines(keepends=True)
        edits = []
        for number, line in enumerate(lines, 1):
            if pattern.match(line):
                new = line.replace(plan.image, plan.target, 1)
                edits.append(Edit(line=number, old=line, new=new))
                lines[number - 1] = new
        if edits:
            plan.files.append(
                FileEdit(path=name, last_commit_id=found["last_commit_id"], edits=edits)
            )
            before = text.splitlines(keepends=True)
            diffs += difflib.unified_diff(before, lines, f"a/{name}", f"b/{name}", n=1)
    plan.diff = "".join(diffs)
    if not plan.files:
        where = folder or "/"
        if len(listed) >= gitlab.PER_PAGE:
            return Text(
                "Only the first {count} files below {path} were looked at, without {image}.",
                count=len(listed),
                path=where,
                image=plan.image,
            )
        return Text(
            "No line below {path} sets {image}. Kustomize or Helm values are not changed yet.",
            path=where,
            image=plan.image,
        )
    safe = re.sub(r"[^a-z0-9.-]+", "-", f"{plan.app}-{plan.target.rsplit(':', 1)[1]}".lower())
    plan.source_branch = f"hlidskjalf/{safe.strip('-')}"
    return None


def _line(image: str) -> re.Pattern[str]:
    """ "image: <name>", maybe as a list item, in quotes or with a comment behind it."""
    quoted = re.escape(image)
    return re.compile(rf"^\s*(-\s+)?image:\s*([\"']?){quoted}\2\s*(#.*)?$", re.DOTALL)


def _others(database: Database, listed: list, plan: ImagePlan) -> list[str]:
    """Clusters that deploy from the same place, so the merge changes them too."""
    found = []
    for name, state in service.states(database, listed).items():
        if name == plan.cluster:
            continue
        for owner in (state.snapshot.owners or {}).values():
            place = _git(owner)
            if (
                place
                and normalized(place.repo) == plan.repo
                and _path(place.path) == _path(plan.place.path)
                and place.revision == plan.place.revision
            ):
                found.append(name)
                break
    return found


def _reuse(snapshot: ClusterSnapshot, plan: ImagePlan) -> Reuse | None:
    for request in snapshot.merge_requests:
        added = [line for line in request.changes.splitlines() if line.startswith("+")]
        if plan.app in request.apps and any(plan.target in line for line in added):
            return Reuse(
                iid=request.iid, title=request.title, url=request.url, author=request.author
            )
    return None


def _compare(plan: ImagePlan, database: Database, examine: Callable[[str, str], Report]) -> None:
    report = cve.reports(database, [plan.cluster], cve.CLUSTER_CVES).get(plan.cluster)
    if report is None:
        plan.gaps.append(Gap("The vulnerabilities of the running image were not checked yet."))
        return
    try:
        new = examine(plan.target, plan.platform)
    except CveError as exc:
        plan.gaps.append(
            Gap(
                "The new image could not be examined: {reason}",
                reason=Text(exc.template, **exc.params),
            )
        )
        return
    before = _keyed(f for f in report.findings if f.image == plan.image)
    after = _keyed(new.findings)
    plan.fixed = [before[key] for key in before if key not in after]
    plan.remaining = [before[key] for key in before if key in after]
    plan.added = [after[key] for key in after if key not in before]
    plan.gaps += new.gaps
    plan.compared = True


def _keyed(findings) -> dict[tuple[str, str], Vulnerability]:
    found: dict[tuple[str, str], Vulnerability] = {}
    for finding in findings:
        key = (finding.id, finding.package)
        found.setdefault(
            key, Vulnerability(id=finding.id, package=finding.package, severity=finding.severity)
        )
    return found


def examiner(
    cache: Path, files: Path, logins: Callable[[str], Login | None]
) -> Callable[[str, str], Report]:
    """Checks a new image as the regular CVE check would."""

    def examine(image: str, platform: str) -> Report:
        return cve.examine(
            cache=cache, files=files, image=image, platform=platform, login=logins(image)
        )

    return examine


def suggested_tag(requests: list[MergeRequest], app: str, image: str) -> str:
    """The tag that an open merge request, for example of Renovate, brings for this image."""
    name = image.split("@")[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    pattern = re.compile(rf"(?<![\w./-]){re.escape(name)}:({_TAG.pattern})")
    for request in requests:
        if app not in request.apps:
            continue
        for line in request.changes.splitlines():
            if line.startswith("+") and (found := pattern.search(line)):
                return found[1]
    return ""
