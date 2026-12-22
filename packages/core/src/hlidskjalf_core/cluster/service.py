# SPDX-License-Identifier: Apache-2.0
"""Asks the clusters of a workspace and keeps the answers in its database."""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from hlidskjalf_core.cluster import clusters, connection, health, merge_requests
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.command import Cancelled
from hlidskjalf_core.cluster.merge_requests import AccessFor
from hlidskjalf_core.cluster.models import ClusterSnapshot
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

CLUSTER = "cluster"
PARALLEL = 4
# A login program may open a browser, and rejected logins can lock an account.
# These clusters are only asked again on request, or after the kubeconfig has changed.
REJECTED = frozenset({"unauthorized", "login"})


@dataclass(frozen=True)
class State:
    """The latest answer of a cluster, or the reason why there is none."""

    name: str
    collected_at: dt.datetime
    snapshot: ClusterSnapshot


def refresh(
    workspace: Workspace,
    database: Database,
    trust: Trust,
    on_state: Callable[[State], None],
    *,
    automatic: bool = False,
    cancel: threading.Event | None = None,
    gitlab: AccessFor | None = None,
) -> None:
    """Ask all clusters. Each answer is saved before it is passed on.

    With access to GitLab, the open merge requests for the applications are read too.
    """
    cancel = cancel or threading.Event()
    listed = clusters.load(workspace)
    if automatic:
        known = states(database, listed)
        listed = [
            cluster
            for cluster in listed
            if cluster.name not in known or not _rejected(workspace, cluster, known[cluster.name])
        ]
    if not listed:
        return
    with ThreadPoolExecutor(PARALLEL) as pool:
        jobs = {pool.submit(ask, workspace, each, trust, cancel, gitlab): each for each in listed}
        for job in as_completed(jobs):
            try:
                snapshot = job.result()
            except Cancelled:
                continue
            on_state(_save(database, jobs[job], snapshot))


def refresh_one(
    workspace: Workspace,
    database: Database,
    cluster: Cluster,
    trust: Trust,
    cancel: threading.Event | None = None,
    gitlab: AccessFor | None = None,
) -> State:
    return _save(database, cluster, ask(workspace, cluster, trust, cancel, gitlab))


def _save(database: Database, cluster: Cluster, snapshot: ClusterSnapshot) -> State:
    now = dt.datetime.now(dt.UTC)
    database.add_snapshot(cluster.name, CLUSTER, now, snapshot.model_dump(mode="json"))
    return State(cluster.name, now, snapshot)


def ask(
    workspace: Workspace,
    cluster: Cluster,
    trust: Trust,
    cancel: threading.Event | None = None,
    gitlab: AccessFor | None = None,
) -> ClusterSnapshot:
    try:
        kubectl, found = connection.open_cluster(workspace, cluster, trust, cancel)
        snapshot = health.collect(kubectl, found, clusters.context_of(workspace, cluster))
        merge_requests.attach(snapshot, gitlab or (lambda _: None))
        return snapshot
    except ClusterError as exc:
        return ClusterSnapshot(
            probe_mode="unreachable",
            id=cluster.id,
            error_kind=exc.kind,
            error=Text(exc.template, **exc.params),
        )


def states(database: Database, listed: Iterable[Cluster]) -> dict[str, State]:
    """What is known about the clusters. Those never asked are missing."""
    found = {}
    for cluster in listed:
        if latest := database.latest_snapshot(cluster.name, CLUSTER):
            snapshot = ClusterSnapshot.model_validate(latest[1])
            # Another cluster may have had this name before.
            if snapshot.id == cluster.id:
                found[cluster.name] = State(cluster.name, latest[0], snapshot)
    return found


def _rejected(workspace: Workspace, cluster: Cluster, state: State) -> bool:
    if state.snapshot.error_kind not in REJECTED:
        return False
    try:
        changed = clusters.path_of(workspace, cluster.kubeconfig).stat().st_mtime
    except OSError:
        return True
    return changed <= state.collected_at.timestamp()
