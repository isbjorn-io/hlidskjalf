# SPDX-License-Identifier: Apache-2.0
"""Open merge requests in the repositories that applications come from.

A merge request concerns an application if it changes a file below the path the
application is deployed from, on the branch that is deployed. An application
installed from a chart has no path of its own: then a merge request in the
repository that defines it must also name the chart.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from hlidskjalf_core import gitlab
from hlidskjalf_core.cluster.models import ClusterSnapshot, MergeRequest, Owner, Place
from hlidskjalf_core.cluster.owners import normalized
from hlidskjalf_core.errors import GitLabError
from hlidskjalf_core.gitlab import Access
from hlidskjalf_core.text import Text

# More are counted, not kept.
KEPT = 100
# Of the changed lines, only the beginning is kept to find images and charts in.
CHANGES = 8000
_DEFAULT = ("", "HEAD")

AccessFor = Callable[[str], Access | None]


@dataclass(frozen=True)
class _Use:
    app: str
    path: str
    revision: str
    # For applications from a chart: the merge request must name it.
    chart: str = ""


def attach(snapshot: ClusterSnapshot, access_for: AccessFor) -> None:
    """Add the open merge requests, and name every repository that could not be asked."""
    if not snapshot.owners:
        return
    found: list[MergeRequest] = []
    gaps = snapshot.missing.setdefault("owners", [])
    for repo, uses in sorted(_uses(snapshot.owners).items()):
        host, _, path = repo.partition("/")
        access = access_for(host)
        if access is None:
            gaps.append(
                Text(
                    "Open merge requests in {repo} are not checked: no GitLab access for {host}.",
                    repo=repo,
                    host=host,
                )
            )
            continue
        try:
            found += _ask(access, repo, path, uses)
        except GitLabError as exc:
            reason = Text(exc.template, **exc.params)
            gaps.append(
                Text(
                    "Open merge requests in {repo} are not checked: {reason}",
                    repo=repo,
                    reason=reason,
                )
            )
    if len(found) > KEPT:
        gaps.append(
            Text("More open merge requests that are not listed: {count}", count=len(found) - KEPT)
        )
    snapshot.merge_requests = found[:KEPT]
    if not gaps:
        del snapshot.missing["owners"]


def _uses(owners: dict[str, Owner]) -> dict[str, list[_Use]]:
    found: dict[str, list[_Use]] = defaultdict(list)
    for app, owner in owners.items():
        for repo, use in _places(app, owner):
            found[repo].append(use)
    return found


def _places(app: str, owner: Owner) -> Iterator[tuple[str, _Use]]:
    charts = [place.chart for place in owner.sources if place.kind != "git" and place.chart]
    for place in _git(owner):
        yield normalized(place.repo), _Use(app, _path(place.path), place.revision)
    if charts:
        # The chart and its version are written where the object of ArgoCD or Flux is defined.
        for place in _git(owner.defined_in):
            for chart in charts:
                yield normalized(place.repo), _Use(app, _path(place.path), place.revision, chart)


def _git(owner: Owner | None) -> list[Place]:
    return [
        place for place in (owner.sources if owner else ()) if place.kind == "git" and place.repo
    ]


def _path(path: str) -> str:
    return path.strip().removeprefix("./").strip("/").removeprefix(".")


def _ask(access: Access, repo: str, path: str, uses: list[_Use]) -> list[MergeRequest]:
    listed = gitlab.open_merge_requests(access, path)
    default = ""
    if any(use.revision in _DEFAULT for use in uses) and listed:
        default = gitlab.project(access, path).get("default_branch", "")
    found = []
    for entry in listed:
        target = entry.get("target_branch", "")
        wanted = [
            use for use in uses if target == (default if use.revision in _DEFAULT else use.revision)
        ]
        if not wanted:
            continue
        changed = gitlab.changes(access, path, int(entry["iid"]))
        files = sorted({item.get("new_path") or item.get("old_path", "") for item in changed})
        text = "\n".join(item.get("diff", "") for item in changed)
        apps = sorted({use.app for use in wanted if _concerns(use, files, text)})
        if apps:
            found.append(
                MergeRequest(
                    repo=repo,
                    iid=int(entry["iid"]),
                    title=str(entry.get("title", "")),
                    url=str(entry.get("web_url", "")),
                    author=str((entry.get("author") or {}).get("username", "")),
                    branch=str(entry.get("source_branch", "")),
                    files=files,
                    apps=apps,
                    changes=text[:CHANGES],
                )
            )
    return found


def _concerns(use: _Use, files: list[str], text: str) -> bool:
    below = any(
        not use.path or name == use.path or name.startswith(f"{use.path}/") for name in files
    )
    return below and (not use.chart or use.chart in text)


def for_image(requests: list[MergeRequest], apps: list[str], image: str) -> list[MergeRequest]:
    """The merge requests for applications that run an image. Those that name it come first."""
    name = image.split("@")[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    short = name.rsplit("/", 1)[-1]
    concerned = [request for request in requests if set(request.apps) & set(apps)]
    return sorted(concerned, key=lambda request: short not in request.changes)
