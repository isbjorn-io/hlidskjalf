# SPDX-License-Identifier: Apache-2.0
"""A server that is a node: found in a cluster, checked, drained and brought back.

The node is cordoned and drained right before the update of its server, and only
uncordoned once the server is fine again. If anything gets stuck on the way, the
node stays cordoned: the protocol keeps that, so it is known after a crash too.
PodDisruptionBudgets are never bypassed. A drain that waits for one too long
ends the rollout.
"""

from __future__ import annotations

import datetime as dt
import re
import threading
import time
from collections.abc import Iterator, Mapping
from typing import Any

from hlidskjalf_core import inventory
from hlidskjalf_core.change import policies
from hlidskjalf_core.change.models import Result
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import service
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.cluster.kubectl import Writer
from hlidskjalf_core.errors import ChangeError, ClusterError, HlidError
from hlidskjalf_core.nodes.models import Drained, NodeRef
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

# How long drain may wait for PodDisruptionBudgets, and the node and its pods to come back.
DRAIN_SECONDS = 300
BACK = dt.timedelta(minutes=10)
POLL = 5.0
_MIRROR = "kubernetes.io/config.mirror"
Found = Iterator[tuple[Result, Text]]


# --- which node -----------------------------------------------------------------


def find(workspace: Workspace, database: Database, host: str) -> NodeRef | None:
    """The node that this server is, if exactly one node of the known clusters fits."""
    try:
        listed = cluster_list.load(workspace)
        entry = next((h for h in inventory.read_hosts(workspace) if h.name == host), None)
    except HlidError:
        return None
    if not listed or entry is None:
        return None
    return match(entry.name, entry.address, service.states(database, listed))


def match(name: str, address: str, states: Mapping[str, service.State]) -> NodeRef | None:
    """The node with this name or address, by the last look at the clusters. Only if one fits."""
    names = {name, name.split(".", 1)[0], address} - {""}
    found = []
    for cluster, state in states.items():
        nodes = state.snapshot.nodes
        for node in nodes:
            if {node.name, node.name.split(".", 1)[0], *node.addresses} & names:
                found.append((cluster, state.snapshot.id, node.name, len(nodes)))
    if len(found) != 1:
        return None
    cluster, number, node, count = found[0]
    return NodeRef(cluster=cluster, cluster_id=number, node=node, nodes=count)


def writer(
    workspace: Workspace, ref: NodeRef, trust: Trust, cancel: threading.Event | None = None
) -> Writer:
    entry = next((each for each in cluster_list.load(workspace) if each.name == ref.cluster), None)
    if entry is None:
        raise ClusterError("The cluster {name} is no longer in the list.", name=ref.cluster)
    if entry.id != ref.cluster_id:
        raise ClusterError(
            "The cluster {name} is another one than when the plan was made.", name=ref.cluster
        )
    return Writer(cluster_list.path_of(workspace, entry.kubeconfig), entry.context, trust, cancel)


# --- checks -----------------------------------------------------------------------


def checks(workspace: Workspace, ref: NodeRef, trust: Trust | None, now: dt.datetime) -> Found:
    """What speaks against draining the node now. Nothing is changed."""
    if trust is None:
        yield Result.UNKNOWN, Text("The cluster {name} was not asked.", name=ref.cluster)
        return
    try:
        yield from _cluster_rules(workspace, ref, now)
        yield from _node_checks(writer(workspace, ref, trust), ref)
    except ClusterError as exc:
        yield Result.BLOCKED, Text(exc.template, **exc.params)


def _cluster_rules(workspace: Workspace, ref: NodeRef, now: dt.datetime) -> Found:
    try:
        rules = policies.for_host(workspace, ref.cluster, now)
    except HlidError as exc:
        yield Result.BLOCKED, Text(exc.template, **exc.params)
        return
    for lock in rules.locks:
        yield Result.BLOCKED, Text("The cluster is locked: {reason}", reason=lock.reason)
    if rules.windows and not rules.open_at(now):
        names = "; ".join(str(window) for window in rules.windows)
        yield (
            Result.BLOCKED,
            Text("Changes are only allowed in the maintenance window: {names}", names=names),
        )


def _node_checks(kubectl: Writer, ref: NodeRef) -> Found:
    nodes = kubectl.get("nodes")["items"]
    node = next((n for n in nodes if n["metadata"]["name"] == ref.node), None)
    if node is None:
        yield Result.BLOCKED, Text("The node {name} no longer exists.", name=ref.node)
        return
    missing = [
        f"{verb} {what}"
        for verb, what in (("patch", "nodes"), ("create", "pods/eviction"), ("delete", "pods"))
        if not kubectl.can(verb, what)
    ]
    if missing:
        yield (
            Result.BLOCKED,
            Text("Permissions are missing for drain: {names}", names=", ".join(missing)),
        )
    if node["spec"].get("unschedulable"):
        yield (
            Result.WARNING,
            Text("{name} is cordoned already. It stays cordoned after the update.", name=ref.node),
        )
    if len(nodes) == 1:
        yield (
            Result.WARNING,
            Text(
                "The cluster has only this node. There is no drain, and everything in it stops "
                "while the node restarts."
            ),
        )
        return
    pods = movable(kubectl.get("pods", "--all-namespaces")["items"], ref.node)
    # One point each, so that an approval covers exactly these.
    for name in sorted(_name(p) for p in pods if not _controller(p)):
        yield (
            Result.WARNING,
            Text("{name} has no controller. The pod is deleted and does not come back.", name=name),
        )
    for name in sorted({_named(p) for p in pods if _has(p, "emptyDir")}):
        yield Result.WARNING, Text("The data of {name} in emptyDir is lost.", name=name)
    yield from _budgets(kubectl, pods)
    yield from _volumes(kubectl, pods, ref.node)
    yield from _room(kubectl, nodes, ref.node)
    yield Result.PASSED, Text("{name} can be drained.", name=ref.node)


def movable(pods: list[dict[str, Any]], node: str) -> list[dict[str, Any]]:
    """The pods that drain evicts from the node: not those of DaemonSets, mirrors or finished."""
    found = []
    for pod in pods:
        meta, spec = pod["metadata"], pod.get("spec") or {}
        if spec.get("nodeName") != node or _MIRROR in (meta.get("annotations") or {}):
            continue
        if (pod.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        if (_controller(pod) or {}).get("kind") == "DaemonSet":
            continue
        found.append(pod)
    return found


def _budgets(kubectl: Writer, pods: list[dict[str, Any]]) -> Found:
    for budget in kubectl.get("poddisruptionbudgets.policy", "--all-namespaces")["items"]:
        meta, status = budget["metadata"], budget.get("status") or {}
        selector = (budget.get("spec") or {}).get("selector") or {}
        if not any(
            p["metadata"].get("namespace") == meta.get("namespace") and _matches(selector, p)
            for p in pods
        ):
            continue
        name = f"{meta.get('namespace')}/{meta['name']}"
        expected, healthy = status.get("expectedPods", 0), status.get("desiredHealthy", 0)
        if expected and healthy >= expected:
            yield (
                Result.BLOCKED,
                Text(
                    "The PodDisruptionBudget {name} allows no pod to be evicted: "
                    "{healthy} of {expected} must stay.",
                    name=name,
                    healthy=healthy,
                    expected=expected,
                ),
            )
        elif status.get("disruptionsAllowed", 0) == 0:
            yield (
                Result.WARNING,
                Text(
                    "The PodDisruptionBudget {name} allows no eviction right now. drain waits for "
                    "it up to {minutes} minutes.",
                    name=name,
                    minutes=DRAIN_SECONDS // 60,
                ),
            )


def _volumes(kubectl: Writer, pods: list[dict[str, Any]], node: str) -> Found:
    claims = {
        (p["metadata"].get("namespace"), v["persistentVolumeClaim"]["claimName"]): _named(p)
        for p in pods
        for v in (p.get("spec") or {}).get("volumes") or ()
        if v.get("persistentVolumeClaim")
    }
    local = sorted({_named(p) for p in pods if _has(p, "hostPath")})
    if claims:
        try:
            bound = {
                (c["metadata"].get("namespace"), c["metadata"]["name"]): c["spec"].get("volumeName")
                for c in kubectl.get("persistentvolumeclaims", "--all-namespaces")["items"]
            }
            volumes = {v["metadata"]["name"]: v for v in kubectl.get("persistentvolumes")["items"]}
        except ClusterError as exc:
            yield (
                Result.UNKNOWN,
                Text(
                    "Whether volumes are bound to the node is not known: {reason}",
                    reason=Text(exc.template, **exc.params),
                ),
            )
            return
        for key, pod in claims.items():
            volume = volumes.get(bound.get(key) or "")
            if volume and _pinned(volume, node):
                local.append(pod)
    for name in sorted(set(local)):
        yield (
            Result.WARNING,
            Text("{name} keeps its data on the node and waits until it is back.", name=name),
        )


def _pinned(volume: dict[str, Any], node: str) -> bool:
    spec = volume.get("spec") or {}
    if spec.get("local") or spec.get("hostPath"):
        return True
    terms = (
        ((spec.get("nodeAffinity") or {}).get("required") or {}).get("nodeSelectorTerms")
    ) or ()
    return any(
        node in (expression.get("values") or ())
        for term in terms
        for expression in term.get("matchExpressions") or ()
    )


def _room(kubectl: Writer, nodes: list[dict[str, Any]], node: str) -> Found:
    """Whether the other nodes have room for what the pods of this node request."""
    pods = [
        p
        for p in kubectl.get("pods", "--all-namespaces")["items"]
        if (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
    ]
    need = _requests(movable(pods, node))
    free = [0.0, 0.0]
    for other in nodes:
        name = other["metadata"]["name"]
        ready = any(
            c.get("type") == "Ready" and c.get("status") == "True"
            for c in (other.get("status") or {}).get("conditions") or ()
        )
        if name == node or other["spec"].get("unschedulable") or not ready:
            continue
        allocatable = (other.get("status") or {}).get("allocatable") or {}
        used = _requests(p for p in pods if (p.get("spec") or {}).get("nodeName") == name)
        free[0] += max(0.0, cpu(allocatable.get("cpu", "0")) - used[0])
        free[1] += max(0.0, memory(allocatable.get("memory", "0")) - used[1])
    if need[0] > free[0] or need[1] > free[1]:
        yield (
            Result.WARNING,
            Text(
                "The other nodes may lack room: {cpu} CPU and {memory} MiB are requested, "
                "{free_cpu} CPU and {free_memory} MiB are free.",
                cpu=round(need[0], 2),
                memory=round(need[1] / 2**20),
                free_cpu=round(free[0], 2),
                free_memory=round(free[1] / 2**20),
            ),
        )


def _requests(pods) -> list[float]:
    total = [0.0, 0.0]
    for pod in pods:
        for container in (pod.get("spec") or {}).get("containers") or ():
            wanted = (container.get("resources") or {}).get("requests") or {}
            total[0] += cpu(str(wanted.get("cpu", "0")))
            total[1] += memory(str(wanted.get("memory", "0")))
    return total


_UNITS = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "Ki": 2**10, "Mi": 2**20}
_UNITS |= {"Gi": 2**30, "Ti": 2**40, "m": 1e-3}


def cpu(text: str) -> float:
    return _quantity(text)


def memory(text: str) -> float:
    return _quantity(text)


def _quantity(text: str) -> float:
    match = re.fullmatch(r"([0-9.]+)(Ki|Mi|Gi|Ti|k|M|G|T|m)?", text.strip())
    if not match:
        return 0.0
    return float(match[1]) * _UNITS[match[2] or ""]


def _controller(pod: dict[str, Any]) -> dict[str, Any] | None:
    owners = pod["metadata"].get("ownerReferences") or ()
    return next((owner for owner in owners if owner.get("controller")), None)


def _has(pod: dict[str, Any], kind: str) -> bool:
    return any(kind in volume for volume in (pod.get("spec") or {}).get("volumes") or ())


def _named(pod: dict[str, Any]) -> str:
    """Its workload, which keeps its name when the pod moves, else the pod itself."""
    return workload(pod) or _name(pod)


def _name(pod: dict[str, Any]) -> str:
    return f"{pod['metadata'].get('namespace', '')}/{pod['metadata']['name']}"


def _matches(selector: dict[str, Any], pod: dict[str, Any]) -> bool:
    labels = pod["metadata"].get("labels") or {}
    if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for expression in selector.get("matchExpressions") or ():
        key, operator = expression.get("key"), expression.get("operator")
        values = expression.get("values") or ()
        if operator == "In" and labels.get(key) not in values:
            return False
        if operator == "NotIn" and labels.get(key) in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return bool(selector)


# --- drain and back ---------------------------------------------------------------


def prepare(
    workspace: Workspace, ref: NodeRef, trust: Trust, cancel: threading.Event | None = None
) -> Drained:
    """What drain is going to do. Nothing is changed yet."""
    kubectl = writer(workspace, ref, trust, cancel)
    node = kubectl.get(f"nodes/{ref.node}")
    if ref.nodes == 1 or len(kubectl.get("nodes")["items"]) == 1:
        return Drained(skipped=True, was_cordoned=bool(node["spec"].get("unschedulable")))
    pods = movable(kubectl.get("pods", "--all-namespaces")["items"], ref.node)
    return Drained(
        was_cordoned=bool(node["spec"].get("unschedulable")),
        boot=((node.get("status") or {}).get("nodeInfo") or {}).get("bootID", ""),
        workloads=sorted({w for p in pods if (w := workload(p))}),
        lost=sorted(_name(p) for p in pods if not _controller(p)),
    )


def empty(
    workspace: Workspace,
    ref: NodeRef,
    trust: Trust,
    drained: Drained,
    cancel: threading.Event | None = None,
) -> None:
    """Cordon the node and evict its pods. If that does not finish, the node stays cordoned."""
    if drained.skipped:
        return
    kubectl = writer(workspace, ref, trust, cancel)
    kubectl.run("cordon", ref.node)
    try:
        kubectl.drain(ref.node, DRAIN_SECONDS)
    except ClusterError as exc:
        raise ChangeError(
            "{node} could not be drained and stays cordoned: {reason}",
            node=ref.node,
            reason=Text(exc.template, **exc.params),
        ) from exc


def drain(
    workspace: Workspace, ref: NodeRef, trust: Trust, cancel: threading.Event | None = None
) -> Drained:
    """Both steps at once."""
    drained = prepare(workspace, ref, trust, cancel)
    empty(workspace, ref, trust, drained, cancel)
    return drained


def workload(pod: dict[str, Any]) -> str:
    """The Deployment or StatefulSet a pod belongs to, as "Deployment web/shop"."""
    owner = _controller(pod)
    if owner is None:
        return ""
    namespace = pod["metadata"].get("namespace", "")
    kind, name = owner["kind"], owner["name"]
    if kind == "ReplicaSet":
        suffix = "-" + ((pod["metadata"].get("labels") or {}).get("pod-template-hash") or "")
        if suffix != "-" and name.endswith(suffix):
            kind, name = "Deployment", name.removesuffix(suffix)
    if kind not in ("Deployment", "StatefulSet", "ReplicaSet"):
        return ""
    return f"{kind} {namespace}/{name}"


_RESOURCES = {
    "Deployment": "deployments.apps",
    "StatefulSet": "statefulsets.apps",
    "ReplicaSet": "replicasets.apps",
}


def back(
    workspace: Workspace,
    ref: NodeRef,
    trust: Trust,
    drained: Drained,
    cancel: threading.Event | None = None,
    wait: dt.timedelta = BACK,
    rebooted: bool = False,
) -> None:
    """Uncordon the node once it is ready, and wait until the pods that moved run again.

    After a restart the node counts only with a new boot: until the kubelet reports,
    the old state stays. While the cluster does not answer, for example because the
    node runs its API, this goes on waiting.
    """
    cancel = cancel or threading.Event()
    kubectl = writer(workspace, ref, trust, cancel)
    deadline = time.monotonic() + wait.total_seconds()
    waiting = ""
    while True:
        try:
            node = kubectl.get(f"nodes/{ref.node}")
        except ClusterError:
            node = {}
        boot = ((node.get("status") or {}).get("nodeInfo") or {}).get("bootID", "")
        if _ready(node) and not (rebooted and drained.boot and boot == drained.boot):
            break
        if time.monotonic() > deadline or cancel.is_set():
            raise ChangeError("{node} did not get ready again and stays cordoned.", node=ref.node)
        cancel.wait(POLL)
    if not drained.was_cordoned and not drained.skipped:
        kubectl.run("uncordon", ref.node)
    while True:
        try:
            waiting = ", ".join(w for w in drained.workloads if not _available(kubectl, w))
        except ClusterError:
            waiting = waiting or ", ".join(drained.workloads)
        if not waiting:
            return
        if time.monotonic() > deadline or cancel.is_set():
            raise ChangeError(
                "{node} is back, but these do not run fully again: {names}",
                node=ref.node,
                names=waiting,
            )
        cancel.wait(POLL)


def _ready(node: dict[str, Any]) -> bool:
    return any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in (node.get("status") or {}).get("conditions") or ()
    )


def _available(kubectl: Writer, name: str) -> bool:
    kind, _, where = name.partition(" ")
    namespace, _, named = where.partition("/")
    found = kubectl.get(
        _RESOURCES[kind], "--namespace", namespace, "--field-selector", f"metadata.name={named}"
    )["items"]
    if not found:
        return True  # gone in the meantime: nothing to wait for
    item = found[0]
    spec, status = item.get("spec") or {}, item.get("status") or {}
    wanted = spec.get("replicas", 1)
    ready = status.get("availableReplicas" if kind != "StatefulSet" else "readyReplicas", 0)
    return ready >= wanted
