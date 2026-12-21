# SPDX-License-Identifier: Apache-2.0
"""Finds out whether a cluster is the right one, and what may be read there."""

from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib import resources

from hlidskjalf_core.cluster import clusters, kubeconfig
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.kubectl import Kubectl
from hlidskjalf_core.cve.models import Gap
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.workspace import Workspace

# What the later queries read. Without one of these a part stays unchecked.
NEEDED = (
    "nodes",
    "namespaces",
    "pods",
    "persistentvolumeclaims",
    "deployments.apps",
    "statefulsets.apps",
    "daemonsets.apps",
    "replicasets.apps",
    "jobs.batch",
    "cronjobs.batch",
    "poddisruptionbudgets.policy",
)
# kubectl supports servers that are at most this many minor versions away.
SKEW = 1


@dataclass(frozen=True)
class Connection:
    id: str
    version: str
    client: str
    missing: tuple[str, ...]
    gaps: tuple[Gap, ...]


@dataclass(frozen=True)
class Identity:
    id: str
    # As the cluster calls it, for example "v1.37.4+k3s1".
    version: str
    client: str


def open_cluster(
    workspace: Workspace, cluster: Cluster, trust: Trust, cancel: threading.Event | None = None
) -> tuple[Kubectl, Identity]:
    """The way to a cluster of the workspace, after making sure that it is still the same one."""
    path = clusters.path_of(workspace, cluster.kubeconfig)
    kubectl = Kubectl(path, cluster.context, trust, cancel)
    found = identify(kubectl)
    if found.id != cluster.id:
        raise ClusterError(
            "The context {context} leads to another cluster than the one that was added as "
            "{name}. Nothing is read from it.",
            kind="other",
            context=cluster.context,
            name=cluster.name,
        )
    return kubectl, found


def add(
    workspace: Workspace,
    name: str,
    path: str,
    context: str,
    trust: Trust,
    *,
    helm: bool = False,
    cancel: threading.Event | None = None,
) -> Connection:
    """Add a cluster after reaching it once. An own login program must be agreed to before."""
    if any(known.name == name for known in clusters.load(workspace)):
        raise ClusterError("{name} is already in the list.", name=name)
    absolute = clusters.path_of(workspace, path)
    if absolute.resolve().is_relative_to(workspace.root.resolve()):
        raise ClusterError(
            "The kubeconfig is in the folder of the workspace. It holds credentials, and the "
            "folder is meant to be passed on. Please move it somewhere else."
        )
    entry = kubeconfig.context(absolute, context)
    found = check(Kubectl(absolute, context, trust, cancel), insecure=entry.insecure)
    cluster = Cluster(name=name, kubeconfig=path, context=context, id=found.id, helm=helm)
    clusters.add(workspace, cluster)
    return found


def identify(kubectl: Kubectl) -> Identity:
    versions = kubectl.json("version", "--output", "json")
    try:
        return Identity(
            id=str(kubectl.get("namespace", "kube-system")["metadata"]["uid"]),
            version=str(versions["serverVersion"]["gitVersion"]),
            client=str(versions["clientVersion"]["gitVersion"]),
        )
    except (KeyError, TypeError) as exc:
        raise ClusterError("The answer of the cluster is unreadable.", kind="answer") from exc


def check(kubectl: Kubectl, *, insecure: bool = False) -> Connection:
    found = identify(kubectl)
    with ThreadPoolExecutor(4) as pool:
        allowed = list(pool.map(lambda resource: kubectl.can("list", resource), NEEDED))
    missing = tuple(name for name, yes in zip(NEEDED, allowed, strict=True) if not yes)
    gaps = []
    if missing:
        gaps.append(
            Gap(
                "These credentials must not read everything that is needed: {names}",
                names=", ".join(missing),
            )
        )
    gaps += doubts(found, insecure=insecure)
    return Connection(found.id, found.version, found.client, missing, tuple(gaps))


def doubts(found: Identity, *, insecure: bool) -> list[Gap]:
    """What makes answers of the cluster less reliable."""
    gaps = []
    distance = _distance(found.version, found.client)
    if distance is None or distance > SKEW:
        gaps.append(
            Gap(
                "kubectl {client} is not made for a cluster with version {server}.",
                client=found.client,
                server=found.version,
            )
        )
    if insecure:
        gaps.append(Gap("The kubeconfig switches off the check of the cluster's certificate."))
    return gaps


def role() -> str:
    """A role for a cluster that allows exactly what this app reads, for copying."""
    return resources.files(__package__).joinpath("role.yaml").read_text(encoding="utf-8")


def _distance(first: str, second: str) -> int | None:
    found = [re.match(r"v?(\d+)\.(\d+)", text) for text in (first, second)]
    if not all(found) or found[0][1] != found[1][1]:
        return None
    return abs(int(found[0][2]) - int(found[1][2]))
