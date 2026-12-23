# SPDX-License-Identifier: Apache-2.0
"""Asks a cluster how it is. Only reads, and keeps no more than what is wrong."""

from __future__ import annotations

import datetime as dt
import re
import socket
import ssl
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509

from hlidskjalf_core.cluster import connection, owners
from hlidskjalf_core.cluster.connection import Identity
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.cluster.kubectl import Kubectl
from hlidskjalf_core.cluster.models import (
    KEPT,
    App,
    Certificate,
    Claim,
    ClusterSnapshot,
    Image,
    Node,
    Owner,
    PodProblem,
    Workload,
)
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.text import Text

PARALLEL = 4
TLS_SECONDS = 10
API_CERTIFICATE = "Kubernetes API"
RESTART_WINDOW = dt.timedelta(hours=1)

ARGO, FLUX = "ArgoCD", "Flux"
_FLUX = (
    "kustomizations.kustomize.toolkit.fluxcd.io",
    "helmreleases.helm.toolkit.fluxcd.io",
    # An application stays "ready" with its old state if its source cannot be fetched.
    "gitrepositories.source.toolkit.fluxcd.io",
    "helmrepositories.source.toolkit.fluxcd.io",
    "ocirepositories.source.toolkit.fluxcd.io",
)
_ARGO = "applications.argoproj.io"
_CERTIFICATES = "certificates.cert-manager.io"
_K3S_CHARTS = "helmcharts.helm.cattle.io"
# What is read, and the rule that needs it. A missing one is only normal if it is optional.
QUERIES = {
    "nodes": "nodes",
    "pods": "pods",
    "deployments.apps": "workloads",
    "statefulsets.apps": "workloads",
    "daemonsets.apps": "workloads",
    "jobs.batch": "pods",
    "cronjobs.batch": "owners",
    "persistentvolumeclaims": "volumes",
}
OPTIONAL = {
    _ARGO: "gitops",
    **dict.fromkeys(_FLUX, "gitops"),
    _CERTIFICATES: "certificates",
    _K3S_CHARTS: "owners",
}
# More applications are counted, not kept with their owner.
OWNERS_KEPT = 4 * KEPT

Items = list[dict[str, Any]]


def collect(kubectl: Kubectl, found: Identity, entry: Context) -> ClusterSnapshot:
    """The state of a cluster whose identity was checked before."""
    missing: dict[str, list[Text]] = defaultdict(list)
    answers: dict[str, Items] = {}

    def ask(resource: str) -> Items | ClusterError:
        try:
            return kubectl.get(resource, "--all-namespaces")["items"]
        except ClusterError as exc:
            return exc
        except (KeyError, TypeError):
            return ClusterError("The answer of the cluster is unreadable.", kind="answer")

    everything = QUERIES | OPTIONAL
    with ThreadPoolExecutor(PARALLEL) as pool:
        certificate = pool.submit(_certificate, entry)
        for resource, answer in zip(everything, pool.map(ask, everything), strict=True):
            if not isinstance(answer, ClusterError):
                answers[resource] = answer
            elif answer.kind != "absent" or resource in QUERIES:
                text = Text(
                    "{name} could not be read: {reason}",
                    name=resource,
                    reason=Text(answer.template, **answer.params),
                )
                missing[everything[resource]].append(text)
    now = dt.datetime.now(dt.UTC)
    problems: dict[str, int] = {}

    def kept(rule: str, entries: Iterable[Any]) -> list[Any]:
        """Not more than anybody can read. The rest is counted and named as not shown."""
        listed = list(entries)
        problems[rule] = max(0, len(listed) - KEPT)
        return listed[:KEPT]

    pods, jobs = answers.get("pods", []), answers.get("jobs.batch", [])
    workloads = [answers.get(f"{name}.apps", []) for name in _WORKLOADS]
    claims = answers.get("persistentvolumeclaims", [])
    argo = answers.get(_ARGO)
    flux = [(resource, answers[resource]) for resource in _FLUX if resource in answers]
    nodes = [_part(_node, item) for item in answers.get("nodes", [])]
    snapshot = ClusterSnapshot(
        id=found.id,
        server=entry.server,
        version=found.version,
        provider=_provider(found.version, answers.get("nodes", [])),
        doubts=[
            Text(gap.template, **gap.params)
            for gap in connection.doubts(found, insecure=entry.insecure)
        ],
        nodes=nodes,
        workloads=sum(map(len, workloads)),
        short=kept("workloads", _all(_short, *workloads)),
        pods=len(pods),
        pod_problems=kept("pods", [*_all(lambda i: _pod(i, now), pods), *_failed_jobs(jobs)]),
        claims=len(claims),
        open_claims=kept("volumes", _all(lambda i: _claim(i, _used_claims(pods)), claims)),
        tools=[ARGO] * (argo is not None) + [FLUX] * bool(flux),
        apps=len(argo or []) + sum(len(items) for _, items in flux[:2]),
        app_problems=kept(
            "gitops",
            [*_all(_argo, argo or []), *(p for _, items in flux for p in _all(_flux, items))],
        ),
        certificates=[
            certificate.result(),
            *(_part(_managed_certificate, item) for item in answers.get(_CERTIFICATES, [])),
        ],
    )
    for rule, count in problems.items():
        if count:
            missing[rule].append(Text("More problems that are not listed: {count}", count=count))
    if "pods" in answers:
        snapshot.images = _part(lambda _: images(pods, nodes, jobs), {})
        found = _part(lambda _: _owners(answers), {})
        if len(found) > OWNERS_KEPT:
            left = len(found) - OWNERS_KEPT
            text = Text("More applications whose owner is not kept: {count}", count=left)
            missing["owners"].append(text)
        snapshot.owners = dict(sorted(found.items())[:OWNERS_KEPT])
    snapshot.missing = dict(missing)
    return snapshot


def _all(function: Callable[[dict], Iterable[Any]], *lists: Items) -> Iterator[Any]:
    for items in lists:
        for item in items:
            yield from _part(lambda entry: list(function(entry)), item)


def _part(function: Callable[[dict], Any], item: dict) -> Any:
    try:
        return function(item)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ClusterError("The answer of the cluster is unreadable.", kind="answer") from exc


def _name(item: dict) -> str:
    meta = item["metadata"]
    return "/".join(filter(None, (meta.get("namespace"), meta["name"])))


def _conditions(item: dict) -> dict[str, dict]:
    return {c["type"]: c for c in (item.get("status") or {}).get("conditions") or ()}


def _owner(item: dict) -> str:
    return next((o["kind"] for o in item["metadata"].get("ownerReferences") or ()), "")


def _short_text(text: object) -> str:
    """Messages can quote whole files. The first line is enough."""
    lines = str(text or "").strip().splitlines()
    return lines[0][:200] if lines else ""


# --- nodes and workloads --------------------------------------------------------


def _node(item: dict) -> Node:
    conditions, info = _conditions(item), item["status"].get("nodeInfo") or {}
    ready = conditions.get("Ready", {}).get("status")
    labels = item["metadata"].get("labels") or {}
    return Node(
        name=item["metadata"]["name"],
        ready={"True": True, "False": False}.get(ready),
        pressure=sorted(
            name for name, c in conditions.items() if name != "Ready" and c["status"] == "True"
        ),
        cordoned=bool(item["spec"].get("unschedulable")),
        control_plane="node-role.kubernetes.io/control-plane" in labels,
        version=info.get("kubeletVersion", ""),
        system=info.get("osImage", ""),
        kernel=info.get("kernelVersion", ""),
        architecture=info.get("architecture", ""),
        os=info.get("operatingSystem", ""),
        addresses=sorted(
            {
                str(entry["address"])
                for entry in item["status"].get("addresses") or ()
                if entry.get("address")
            }
        ),
        internal=_address(item, "InternalIP"),
        external=_address(item, "ExternalIP"),
    )


def _address(item: dict, kind: str) -> str:
    return next(
        (
            str(entry["address"])
            for entry in item["status"].get("addresses") or ()
            if entry.get("type") == kind and entry.get("address")
        ),
        "",
    )


def _provider(version: str, nodes: Items) -> str:
    if "-eks-" in version:
        return "EKS"
    if "-gke." in version:
        return "GKE"
    if any("kubernetes.azure.com/cluster" in (n["metadata"].get("labels") or {}) for n in nodes):
        return "AKS"
    return ""


_WORKLOADS = {"deployments": "Deployment", "statefulsets": "StatefulSet", "daemonsets": "DaemonSet"}


def _short(item: dict) -> Iterator[Workload]:
    status = item.get("status") or {}
    if item["kind"] == "DaemonSet":
        wanted = status.get("desiredNumberScheduled", 0)
        available = status.get("numberAvailable", 0)
    else:
        wanted = item["spec"].get("replicas", 1)
        available = status.get("availableReplicas", 0)
    if available < wanted:
        yield Workload(kind=item["kind"], name=_name(item), available=available, wanted=wanted)


# --- pods -----------------------------------------------------------------------

# Reasons of a waiting container that mean that something is wrong.
_IMAGE = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}
_START = {"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}


def _pod(item: dict, now: dt.datetime) -> Iterator[PodProblem]:
    """At most one problem: the one that explains the others."""
    status, meta, name = item["status"], item["metadata"], _name(item)
    phase, conditions = status.get("phase"), _conditions(item)
    if deleted := meta.get("deletionTimestamp"):
        yield PodProblem(kind="terminating", name=name, since=deleted)
        return
    if phase == "Succeeded":
        return
    job = _owner(item) == "Job"
    if phase == "Failed":
        # Of a job only the end of the job itself counts.
        if not job:
            detail = _short_text(status.get("reason") or status.get("message"))
            yield PodProblem(kind="failed", name=name, detail=detail)
        return
    containers = [
        *(status.get("initContainerStatuses") or ()),
        *(status.get("containerStatuses") or ()),
    ]
    restarted = []
    for container in containers:
        state = container.get("state") or {}
        reason = (state.get("waiting") or {}).get("reason", "")
        ended = state.get("terminated") or {}
        restarts = container.get("restartCount", 0)
        if reason == "CrashLoopBackOff" or (ended.get("exitCode") and restarts and not job):
            yield PodProblem(kind="crash", name=name, restarts=restarts)
            return
        if reason in _IMAGE:
            yield PodProblem(kind="image", name=name, detail=container.get("image", ""))
            return
        if reason in _START:
            yield PodProblem(kind="start", name=name, detail=reason)
            return
        before = (container.get("lastState") or {}).get("terminated") or {}
        if restarts and before.get("finishedAt"):
            if now - dt.datetime.fromisoformat(before["finishedAt"]) < RESTART_WINDOW:
                restarted.append(restarts)
    scheduled, ready = conditions.get("PodScheduled", {}), conditions.get("Ready", {})
    if scheduled.get("status") == "False":
        detail = _short_text(scheduled.get("message"))
        since = scheduled.get("lastTransitionTime")
        yield PodProblem(kind="unscheduled", name=name, detail=detail, since=since)
    elif phase == "Unknown":
        yield PodProblem(kind="unknown", name=name)
    elif restarted:
        yield PodProblem(kind="restarts", name=name, restarts=max(restarted))
    elif ready.get("status") != "True":
        since = ready.get("lastTransitionTime") or meta.get("creationTimestamp")
        yield PodProblem(kind="not_ready", name=name, since=since)


def _failed_jobs(jobs: Items) -> Iterator[PodProblem]:
    """Of repeated jobs only the latest run counts."""
    latest: dict[tuple, dict] = {}
    for item in _all(lambda entry: [entry], jobs):
        owners = item["metadata"].get("ownerReferences") or ({"uid": item["metadata"]["uid"]},)
        # A run that has not ended yet says nothing.
        if not {"Complete", "Failed"} & set(_conditions(item)):
            continue
        known = latest.get(owners[0]["uid"])
        created = item["metadata"]["creationTimestamp"]
        if known is None or created > known["metadata"]["creationTimestamp"]:
            latest[owners[0]["uid"]] = item
    for item in latest.values():
        failed = _conditions(item).get("Failed", {})
        if failed.get("status") == "True":
            yield PodProblem(
                kind="job", name=_name(item), detail=_short_text(failed.get("message"))
            )


# --- volumes ----------------------------------------------------------------------


def _used_claims(pods: Items) -> set[str]:
    return {
        f"{pod['metadata']['namespace']}/{volume['persistentVolumeClaim']['claimName']}"
        for pod in pods
        for volume in pod["spec"].get("volumes") or ()
        if volume.get("persistentVolumeClaim")
    }


def _claim(item: dict, used: set[str]) -> Iterator[Claim]:
    name, phase = _name(item), (item.get("status") or {}).get("phase")
    # Many volumes are only made for the first pod. Without a pod waiting is normal.
    if phase == "Lost" or (phase != "Bound" and name in used):
        since = item["metadata"].get("creationTimestamp")
        yield Claim(name=name, lost=phase == "Lost", since=since)


# --- GitOps -------------------------------------------------------------------------


def _argo(item: dict) -> Iterator[App]:
    status = item.get("status") or {}
    health = (status.get("health") or {}).get("status", "")
    sync = (status.get("sync") or {}).get("status", "")
    messages = [c.get("message") for c in status.get("conditions") or () if c.get("message")]
    if operation := (status.get("operationState") or {}):
        if operation.get("phase") in ("Failed", "Error"):
            messages.append(operation.get("message"))
    detail = _short_text(messages[0]) if messages else ""
    app = {"tool": ARGO, "kind": "Application", "name": _name(item)}
    if health == "Degraded":
        yield App(**app, state="failed", detail=detail or health)
    if sync == "OutOfSync":
        yield App(**app, state="differs", detail=detail)
    elif sync != "Synced" or health in ("", "Unknown"):
        yield App(**app, state="unknown", detail=detail)
    elif health == "Missing":
        yield App(**app, state="differs", detail=detail or health)


def _flux(item: dict) -> Iterator[App]:
    ready = _conditions(item).get("Ready", {})
    app = {"tool": FLUX, "kind": item["kind"], "name": _name(item)}
    if item["spec"].get("suspend"):
        yield App(**app, state="paused")
    elif ready.get("status") == "False":
        yield App(**app, state="failed", detail=_short_text(ready.get("message")))


# --- certificates -------------------------------------------------------------------


def _certificate(entry: Context) -> Certificate:
    """The certificate of the API server. kubectl has checked in the same round who signed it."""
    address = urlsplit(entry.server)
    if address.scheme != "https" or not address.hostname:
        return Certificate(name=API_CERTIFICATE, problem=entry.server)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(
            (address.hostname, address.port or 443), timeout=TLS_SECONDS
        ) as plain:
            with context.wrap_socket(
                plain, server_hostname=entry.tls_name or address.hostname
            ) as secured:
                data = secured.getpeercert(binary_form=True)
        ends = x509.load_der_x509_certificate(data).not_valid_after_utc
    except (OSError, ValueError, TypeError) as exc:
        # For example because kubectl uses a proxy.
        return Certificate(name=API_CERTIFICATE, problem=str(exc) or type(exc).__name__)
    return Certificate(name=API_CERTIFICATE, not_after=ends)


def _managed_certificate(item: dict) -> Certificate:
    status, ready = item.get("status") or {}, _conditions(item).get("Ready", {})
    failed = ready.get("status") == "False"
    return Certificate(
        name=_name(item),
        not_after=status.get("notAfter"),
        renewal_at=status.get("renewalTime"),
        problem=_short_text(ready.get("message")) or "not ready" if failed else "",
    )


def minor(version: str) -> str:
    """1.37 for v1.37.4+k3s1."""
    found = re.match(r"v?(\d+\.\d+)", version)
    return found[1] if found else ""


# --- images -------------------------------------------------------------------------

# More applications for one image are counted, not named.
APPS_PER_IMAGE = 20
# The prefixes of container runtimes before the digest.
_RUNTIMES = ("docker-pullable://", "docker://", "containerd://", "cri-o://")


def images(pods: Items, nodes: list[Node], jobs: Items = ()) -> list[Image]:
    """The images that run, once for each digest and architecture.

    Pods that have ended do not count. Without a digest from a registry an image is
    listed with the reason, because it cannot be examined.
    """
    platforms = {node.name: f"{node.os or 'linux'}/{node.architecture}" for node in nodes}
    cron = _cron_jobs(jobs)
    found: dict[tuple[str, str, str], Image] = {}
    apps: dict[tuple[str, str, str], dict[str, None]] = defaultdict(dict)
    for pod in pods:
        status = pod.get("status") or {}
        if status.get("phase") in ("Succeeded", "Failed"):
            continue
        app, spec = _app(pod, cron), pod.get("spec") or {}
        platform = platforms.get(spec.get("nodeName", ""), "")
        # The runtime may name an image by its ID. The pod has the name the user wrote.
        written = {
            container.get("name"): container.get("image", "")
            for key in ("initContainers", "containers", "ephemeralContainers")
            for container in spec.get(key) or ()
        }
        containers = [
            *(status.get("initContainerStatuses") or ()),
            *(status.get("containerStatuses") or ()),
            *(status.get("ephemeralContainerStatuses") or ()),
        ]
        for container in containers:
            name = written.get(container.get("name")) or container.get("image", "")
            digest, problem = _digest(container.get("imageID", ""))
            if not platform and not problem:
                problem = "node"
            key = (digest or name, platform, problem)
            if key not in found:
                found[key] = Image(name=name, digest=digest, platform=platform, problem=problem)
            apps[key][app] = None
    for key, image in found.items():
        listed = sorted(apps[key])
        image.apps, image.more = listed[:APPS_PER_IMAGE], max(0, len(listed) - APPS_PER_IMAGE)
    return sorted(found.values(), key=lambda image: (image.name, image.platform))


def _digest(text: str) -> tuple[str, str]:
    """Repository and digest, or why there is none."""
    for prefix in _RUNTIMES:
        text = text.removeprefix(prefix)
    if not text:
        # The image is still being loaded, or could not be.
        return "", "missing"
    if "@sha256:" not in text:
        # Only the node knows it, for example after "k3s ctr images import".
        return "", "local"
    return text, ""


def _app(pod: dict, cron: dict[str, str] | None = None) -> str:
    """The application a pod belongs to, as a user knows it."""
    meta = pod["metadata"]
    owner = next(iter(meta.get("ownerReferences") or ()), None)
    name, namespace = meta["name"], meta.get("namespace", "")
    if owner:
        name = owner["name"]
        suffix = "-" + ((meta.get("labels") or {}).get("pod-template-hash") or "")
        if owner["kind"] == "ReplicaSet" and suffix != "-" and name.endswith(suffix):
            name = name.removesuffix(suffix)
        elif owner["kind"] == "Job":
            name = (cron or {}).get(f"{namespace}/{name}", name)
    return f"{namespace}/{name}"


def _cron_jobs(jobs: Items) -> dict[str, str]:
    """The CronJob of each job that one has started."""
    found = {}
    for job in jobs:
        meta = job["metadata"]
        owner = next(iter(meta.get("ownerReferences") or ()), {})
        if owner.get("kind") == "CronJob":
            found[f"{meta.get('namespace', '')}/{meta['name']}"] = owner["name"]
    return found


def _owners(answers: dict[str, Items]) -> dict[str, Owner]:
    """Who manages each application: workloads, CronJobs, jobs and pods of their own."""
    jobs, cron = answers.get("jobs.batch", []), _cron_jobs(answers.get("jobs.batch", []))
    tops: dict[str, dict] = {}
    for resource in ("deployments.apps", "statefulsets.apps", "daemonsets.apps", "cronjobs.batch"):
        for item in answers.get(resource, []):
            tops[_name(item)] = item
    for job in jobs:
        if _name(job) not in cron:
            tops.setdefault(_name(job), job)
    for pod in answers.get("pods", []):
        # For example the pods of a ReplicaSet without Deployment, or of a static pod.
        tops.setdefault(_app(pod, cron), pod)
    found = owners.Inventory(
        argo=answers.get(_ARGO),
        kustomizations=answers.get(_FLUX[0]),
        helm_releases=answers.get(_FLUX[1]),
        sources={
            "GitRepository": answers.get(_FLUX[2], []),
            "HelmRepository": answers.get(_FLUX[3], []),
            "OCIRepository": answers.get(_FLUX[4], []),
        },
        k3s_charts=answers.get(_K3S_CHARTS, []),
    )
    return {name: owners.owner(item, found) for name, item in tops.items()}
