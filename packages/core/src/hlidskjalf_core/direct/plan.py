# SPDX-License-Identifier: Apache-2.0
"""Plans a new image or chart version for an application that no GitOps tool manages.

Nothing changes here. The cluster works out the result itself in a dry run, and
the plan keeps the diff of it. Secrets are left out of the diff, and of the
values of a release only the paths that set the image are kept.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import threading
import uuid
from collections.abc import Callable, Iterator
from typing import Any

from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import owners as tools
from hlidskjalf_core.cluster import service
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.kubectl import Writer
from hlidskjalf_core.cluster.models import ClusterSnapshot, Owner
from hlidskjalf_core.cve.models import Gap, Report
from hlidskjalf_core.direct import manifests
from hlidskjalf_core.direct.models import CHART, HELM, IMAGE, KUBECTL, DirectPlan, Workload
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.gitops import plan as gitops_plans
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

RESOURCES = {
    "Deployment": "deployments.apps",
    "StatefulSet": "statefulsets.apps",
    "DaemonSet": "daemonsets.apps",
}
_VERSION = re.compile(r"v?\d+(\.\d+){0,2}([-+][\w.-]+)?")
_LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
# A dry run of helm renders the whole chart, which can take a while.
HELM_SECONDS = 120


def writer_for(
    workspace: Workspace, entry: Cluster, trust: Trust, cancel: threading.Event | None = None
) -> Writer:
    return Writer(cluster_list.path_of(workspace, entry.kubeconfig), entry.context, trust, cancel)


def make(
    workspace: Workspace,
    database: Database,
    trust: Trust,
    *,
    cluster: str,
    app: str,
    image: str = "",
    tag: str = "",
    version: str = "",
    source: str = "",
    examine: Callable[[str, str], Report] | None = None,
    cancel: threading.Event | None = None,
) -> DirectPlan:
    """Work out the plan and keep it: a new tag for an image, or a new version of the chart."""
    listed = cluster_list.load(workspace)
    entry = next((each for each in listed if each.name == cluster), None)
    states = service.states(database, listed)
    if entry is None or cluster not in states:
        raise ClusterError("The cluster {name} was not queried yet.", name=cluster)
    snapshot = states[cluster].snapshot
    owner = (snapshot.owners or {}).get(app) or Owner()
    plan = DirectPlan(
        id=uuid.uuid4().hex,
        cluster=cluster,
        cluster_id=entry.id,
        created_at=dt.datetime.now(dt.UTC),
        app=app,
        owner=owner,
        way=HELM if owner.tool == tools.HELM else KUBECTL,
        change=CHART if version and not image else IMAGE,
        image=image,
        target=image if image else version,
        platform=gitops_plans._platform(snapshot, image) if image else "",
        release=owner.name if owner.tool == tools.HELM else "",
        source=source.strip(),
    )
    writer = writer_for(workspace, entry, trust, cancel)
    try:
        plan.problem = _work_out(plan, entry, snapshot, writer, tag, version)
    except ClusterError as exc:
        plan.problem = Text(exc.template, **exc.params)
    if plan.problem is None and plan.change == IMAGE and examine:
        gitops_plans._compare(plan, database, examine)  # type: ignore[arg-type]
    database.add_cluster_plan(plan.id, cluster, plan.created_at, plan.model_dump(mode="json"))
    return plan


def load(database: Database, name: str) -> DirectPlan | None:
    stored = database.cluster_plan(name)
    if not stored or "way" not in stored:
        return None
    return DirectPlan.model_validate(stored)


def last_source(database: Database, cluster: str, release: str) -> str:
    """Where the chart of a release came from at the last plan, to offer it again."""
    for stored in database.cluster_plans(cluster):
        if stored.get("release") == release and stored.get("source"):
            return str(stored["source"])
    return ""


def _work_out(
    plan: DirectPlan,
    entry: Cluster,
    snapshot: ClusterSnapshot,
    writer: Writer,
    tag: str,
    version: str,
) -> Text | None:
    if not snapshot.reachable:
        return Text("The cluster did not answer at the last query.")
    tool = plan.owner.tool
    if tool in (tools.ARGO, tools.FLUX):
        return Text(
            "{tool} manages {app}. It is changed by merge request.", tool=tool, app=plan.app
        )
    if tool == tools.UNCLEAR:
        return Text("It is unclear who manages {app}, so there is no plan.", app=plan.app)
    if tool == tools.K3S:
        return Text("k3s manages {app} and would undo the change.", app=plan.app)
    if plan.change == IMAGE:
        if not any(
            plan.image == each.name and plan.app in each.apps for each in snapshot.images or ()
        ):
            return Text("{image} does not run in {app}.", image=plan.image, app=plan.app)
        try:
            plan.target = gitops_plans.target_of(plan.image, tag)
        except ValueError as exc:
            if str(exc) == "digest":
                return Text(
                    "The image is pinned by its digest. Such a change cannot be planned yet."
                )
            return Text("{tag} is not a valid tag.", tag=tag)
        if plan.target == plan.image:
            return Text("The image already has this tag.")
    if plan.way == HELM:
        if not entry.helm:
            return Text(
                "Helm is not allowed for {cluster}. Helm keeps its releases in secrets, "
                "which the app only reads with permission.",
                cluster=plan.cluster,
            )
        return _helm(plan, writer, tag, version)
    if plan.change == CHART:
        return Text("{app} does not come from a chart.", app=plan.app)
    return _kubectl(plan, writer)


# --- kubectl ------------------------------------------------------------------------


def workload(writer: Writer, app: str) -> tuple[str, dict[str, Any]] | None:
    """The Deployment, StatefulSet or DaemonSet of an application, as the cluster has it now."""
    namespace, name = app.split("/", 1)
    for kind, resource in RESOURCES.items():
        found = writer.get(
            resource, "--namespace", namespace, "--field-selector", f"metadata.name={name}"
        )
        if items := found.get("items"):
            return kind, items[0]
    return None


def _kubectl(plan: DirectPlan, writer: Writer) -> Text | None:
    found = workload(writer, plan.app)
    if found is None:
        return Text(
            "{app} is no Deployment, StatefulSet or DaemonSet. Only those are changed.",
            app=plan.app,
        )
    kind, item = found
    namespace, name = plan.app.split("/", 1)
    plan.workload = Workload(kind=kind, namespace=namespace, name=name)
    plan.workloads = [plan.workload]
    pod = item["spec"]["template"]["spec"]
    patch: dict[str, list[dict[str, str]]] = {}
    # After a failed change the workload names another tag than the pods that still run.
    for same in (
        lambda image: image == plan.image,
        lambda image: _repo(image) == _repo(plan.image),
    ):
        for group in ("initContainers", "containers"):
            named = [c["name"] for c in pod.get(group) or () if same(c.get("image", ""))]
            if named:
                patch[group] = [{"name": each, "image": plan.target} for each in named]
        if patch:
            break
    if not patch:
        return Text("{image} does not run in {app}.", image=plan.image, app=plan.app)
    plan.patch = {"spec": {"template": {"spec": patch}}}
    plan.diff = dry_run_kubectl(plan, writer, item)
    if _LAST_APPLIED in ((item.get("metadata") or {}).get("annotations") or {}):
        plan.gaps.append(
            Gap(
                "{app} was applied from files with kubectl apply. They still name the old "
                "image, and applying them again undoes the change.",
                app=plan.app,
            )
        )
    else:
        plan.gaps.append(
            Gap(
                "The change is only made in the cluster. Deploying {app} again from "
                "elsewhere undoes it.",
                app=plan.app,
            )
        )
    if not plan.diff:
        return Text("The dry run changes nothing.")
    return None


def dry_run_kubectl(plan: DirectPlan, writer: Writer, item: dict[str, Any]) -> str:
    """The diff of the patch, worked out by the cluster against this state of the object."""
    assert plan.workload is not None
    body = with_version(plan.patch, item)
    after = writer.patch(
        RESOURCES[plan.workload.kind],
        plan.workload.namespace,
        plan.workload.name,
        body,
        dry_run=True,
    )
    return manifests.diff(
        {manifests.key(item): manifests.cleaned(item)},
        {manifests.key(after): manifests.cleaned(after)},
    )


def with_version(patch: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    """The patch, valid only for exactly this state of the object."""
    version = item["metadata"]["resourceVersion"]
    return {"metadata": {"resourceVersion": version}, **patch}


# --- helm ---------------------------------------------------------------------------


def _helm(plan: DirectPlan, writer: Writer, tag: str, version: str) -> Text | None:
    namespace, name = plan.namespace, plan.release_name
    meta = _json(writer.helm("get", "metadata", name, "--namespace", namespace, "--output", "json"))
    plan.chart, plan.version = str(meta.get("chart", "")), str(meta.get("version", ""))
    plan.revision = int(meta.get("revision") or 0)
    status = str(meta.get("status", ""))
    if status.startswith("pending"):
        return Text("The release {name} is busy: {status}", name=plan.release, status=status)
    if status != "deployed":
        plan.gaps.append(Gap("The release {name} is {status}.", name=plan.release, status=status))
    if not plan.source:
        return Text(
            "Where the chart {chart} comes from is not known. Please give its repository "
            "or oci:// address.",
            chart=plan.chart,
        )
    if not plan.source.startswith(("https://", "http://", "oci://")):
        return Text("{source} is no address of a chart repository.", source=plan.source)
    if plan.change == CHART:
        if not _VERSION.fullmatch(version):
            return Text("{version} is not a valid version.", version=version)
        if version == plan.version:
            return Text("The release has this version of the chart already.")
        plan.image, plan.target = plan.version, version
    else:
        values = _json(
            writer.helm(
                "get", "values", name, "--namespace", namespace, "--all", "--output", "json"
            )
        )
        # The values stay here: only the paths that set the image go into the plan.
        app_version = str(meta.get("appVersion") or "")
        paths = list(image_paths(values, plan.image, app_version))
        # After a failed upgrade the values name another tag than the pods that still run.
        paths = paths or list(image_paths(values, plan.image, app_version, any_tag=True))
        if not paths:
            return Text(
                "No value of the chart {chart} sets {image}. A new version of the chart "
                "may bring a newer image.",
                chart=plan.chart,
                image=plan.image,
            )
        new_tag = plan.target.rsplit(":", 1)[1]
        plan.values = [f"{path}={plan.target if whole else new_tag}" for path, whole in paths]
    before, after, hooks = dry_run_helm(plan, writer)
    plan.diff = manifests.diff(before[0], after[0])
    plan.secrets = sorted({*before[1], *after[1]})
    plan.hooks = hooks
    plan.workloads = [
        Workload(kind=kind, namespace=where, name=named)
        for changed in manifests.changed(before[0], after[0])
        for kind, where, named in [_split(changed, namespace)]
        if kind in manifests.WORKLOADS
    ]
    if plan.secrets:
        plan.gaps.append(
            Gap("Secrets are neither shown nor compared: {names}", names=", ".join(plan.secrets))
        )
    if hooks:
        plan.gaps.append(
            Gap("The chart runs these hooks at the upgrade: {names}", names=", ".join(hooks))
        )
    if not plan.diff:
        return Text("The dry run changes nothing.")
    if plan.change == IMAGE and not any(plan.target in line for line in plan.diff.splitlines()):
        return Text(
            "The values {names} do not change the image.",
            names=", ".join(v.split("=", 1)[0] for v in plan.values),
        )
    return None


def upgrade_arguments(plan: DirectPlan) -> list[str]:
    """helm upgrade for the plan, as it is run in the dry run and for real."""
    if plan.source.startswith("oci://"):
        chart, repo = plan.source, []
    else:
        chart, repo = plan.chart, ["--repo", plan.source]
    version = plan.target if plan.change == CHART else plan.version
    arguments = ["upgrade", plan.release_name, chart, *repo, "--version", version]
    arguments += ["--namespace", plan.namespace, "--reset-then-reuse-values"]
    for value in plan.values:
        arguments += ["--set-string", value]
    return arguments


Manifest = tuple[dict[str, dict[str, Any]], list[str]]


def dry_run_helm(plan: DirectPlan, writer: Writer) -> tuple[Manifest, Manifest, list[str]]:
    """The objects of the release now and after the upgrade, and the hooks it would run."""
    namespace, name = plan.namespace, plan.release_name
    current = writer.helm("get", "manifest", name, "--namespace", namespace)
    arguments = [*upgrade_arguments(plan), "--dry-run=server", "--hide-secret", "--output", "json"]
    answer = _json(writer.helm(*arguments, seconds=HELM_SECONDS))
    chart = ((answer.get("chart") or {}).get("metadata") or {}).get("name", "")
    if chart and chart != plan.chart:
        raise ClusterError(
            "The chart at {source} is called {found}, but the release uses {chart}.",
            kind="answer",
            source=plan.source,
            found=chart,
            chart=plan.chart,
        )
    hooks = sorted(
        str(hook.get("name", ""))
        for hook in answer.get("hooks") or ()
        if {"pre-upgrade", "post-upgrade"} & set(hook.get("events") or ())
    )
    return (
        manifests.documents(current, namespace),
        manifests.documents(str(answer.get("manifest", "")), namespace),
        hooks,
    )


def image_paths(
    values: Any, image: str, app_version: str, *, any_tag: bool = False
) -> Iterator[tuple[str, bool]]:
    """Paths of the values that set the image: for its tag, or for the whole name if True."""
    name, _, tag = image.rpartition(":") if ":" in image.rsplit("/", 1)[-1] else (image, "", "")
    for path, item in _dicts(values, []):
        written = item.get("image")
        if isinstance(written, str) and (
            written == image or any_tag and _same(_repo(written), name)
        ):
            yield _joined([*path, "image"]), True
        repository = item.get("repository")
        if not isinstance(repository, str) or "tag" not in item and not app_version:
            continue
        registry = item.get("registry") if isinstance(item.get("registry"), str) else ""
        full = f"{registry}/{repository}" if registry else repository
        found_tag = str(item.get("tag") or app_version)
        if _same(full, name) and (any_tag or found_tag in (tag, f"v{tag}")):
            yield _joined([*path, "tag"]), False


def _repo(image: str) -> str:
    """The image without tag or digest."""
    image = image.split("@", 1)[0]
    return image.rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else image


def _dicts(value: Any, path: list[str]) -> Iterator[tuple[list[str], dict[str, Any]]]:
    if isinstance(value, dict):
        yield path, value
        for key, inner in value.items():
            yield from _dicts(inner, [*path, str(key)])


def _joined(path: list[str]) -> str:
    """A path for --set: dots and commas in keys are escaped."""
    return ".".join(
        part.replace("\\", "\\\\").replace(".", "\\.").replace(",", "\\,") for part in path
    )


def _same(first: str, second: str) -> bool:
    def plain(name: str) -> str:
        for prefix in ("docker.io/", "index.docker.io/", "library/"):
            name = name.removeprefix(prefix)
        return name

    return plain(first) == plain(second)


def _split(name: str, namespace: str) -> tuple[str, str, str]:
    kind, _, rest = name.partition(" ")
    where, _, named = rest.rpartition("/")
    return kind, where or namespace, named


def _json(text: str) -> dict[str, Any]:
    try:
        found = json.loads(text)
    except ValueError as exc:
        raise ClusterError("The answer of helm is unreadable.", kind="answer") from exc
    if not isinstance(found, dict):
        raise ClusterError("The answer of helm is unreadable.", kind="answer")
    return found
