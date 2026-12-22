# SPDX-License-Identifier: Apache-2.0
"""Changes directly in a cluster with kubectl or helm: plan, checks, approval and rollout."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change.models import Result
from hlidskjalf_core.cluster import clusters, service
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.models import ClusterSnapshot, Image, Owner
from hlidskjalf_core.direct import plan as plans
from hlidskjalf_core.direct import run
from hlidskjalf_core.errors import ChangeError, ClusterError
from hlidskjalf_core.files import YamlFile

OLD, NEW = "ghcr.io/team/shop:1.0", "ghcr.io/team/shop:1.1"
APP = "web/shop"
SECRET = "geheim-4711"
NOW = dt.datetime.now(dt.UTC)


def stamp(moment):
    return moment.isoformat().replace("+00:00", "Z")


def deployment(image=OLD, version="5", annotations=None):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "shop",
            "namespace": "web",
            "resourceVersion": version,
            "generation": 1,
            "uid": "u-1",
            "annotations": annotations or {},
        },
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "shop"}},
            "template": {
                "metadata": {"labels": {"app": "shop"}},
                "spec": {
                    "containers": [
                        {"name": "shop", "image": image, "env": [{"name": "MODE", "value": "x"}]},
                        {"name": "helper", "image": "busybox:1.37"},
                    ]
                },
            },
        },
        "status": {
            "observedGeneration": 1,
            "replicas": 2,
            "updatedReplicas": 2,
            "availableReplicas": 2,
        },
    }


def pod(name, image, created, waiting=""):
    state = {"waiting": {"reason": waiting}} if waiting else {"running": {}}
    return {
        "metadata": {"name": name, "namespace": "web", "creationTimestamp": stamp(created)},
        "spec": {"containers": [{"name": "shop", "image": image}]},
        "status": {"containerStatuses": [{"name": "shop", "state": state}]},
    }


def rendered(tag, secret=SECRET):
    """What the chart renders: a deployment, a service and a secret."""
    return f"""---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
  labels: {{chart: shop-1.0.0}}
spec:
  replicas: 2
  selector: {{matchLabels: {{app: shop}}}}
  template:
    metadata: {{labels: {{app: shop}}}}
    spec:
      containers:
        - name: shop
          image: "ghcr.io/team/shop:{tag}"
---
apiVersion: v1
kind: Service
metadata: {{name: shop}}
spec: {{ports: [{{port: 80}}]}}
---
apiVersion: v1
kind: Secret
metadata: {{name: shop-login}}
stringData: {{password: "{secret}"}}
"""


class FakeCluster:
    """What kubectl and helm would answer. Changes only when not a dry run."""

    def __init__(self):
        self.objects = {("deployments.apps", "web", "shop"): deployment()}
        self.pods = [pod("shop-a", OLD, NOW - dt.timedelta(days=1))]
        self.denied: set[tuple[str, str]] = set()
        self.changes: list = []
        # What the pods do after a change: "good" or a waiting reason such as ImagePullBackOff.
        self.outcome = "good"
        self.tag = "1.0"
        self.values = {
            "image": {"repository": "ghcr.io/team/shop", "tag": "1.0"},
            "db": {"password": SECRET},
        }
        self.hooks: list = []
        self.calls: list = []

    def writer(self, *_, **__):
        return self

    # kubectl
    def get(self, what, *arguments):
        options = dict(zip(arguments[::2], arguments[1::2], strict=False))
        namespace = options.get("--namespace")
        if what == "pods":
            return {"items": copy.deepcopy(self.pods)}
        name = options["--field-selector"].removeprefix("metadata.name=")
        found = self.objects.get((what, namespace, name))
        return {"items": [copy.deepcopy(found)] if found else []}

    def patch(self, kind, namespace, name, body, *, dry_run):
        item = self.objects[(kind, namespace, name)]
        if body["metadata"]["resourceVersion"] != item["metadata"]["resourceVersion"]:
            raise ClusterError("The object has been modified.", kind="conflict")
        new = copy.deepcopy(item)
        for container in body["spec"]["template"]["spec"]["containers"]:
            for existing in new["spec"]["template"]["spec"]["containers"]:
                if existing["name"] == container["name"]:
                    existing["image"] = container["image"]
        new["metadata"]["resourceVersion"] = str(int(item["metadata"]["resourceVersion"]) + 1)
        if not dry_run:
            self.changes.append(("patch", body))
            self._roll(new, new["spec"]["template"]["spec"]["containers"][0]["image"])
            self.objects[(kind, namespace, name)] = new
        return new

    def can(self, verb, what, namespace=""):
        return (verb, what) not in self.denied

    # helm
    def helm(self, *arguments, seconds=30):
        self.calls.append(arguments)
        if arguments[:2] == ("get", "metadata"):
            return json.dumps(
                {
                    "chart": "shop",
                    "version": "1.0.0",
                    "appVersion": "1.0",
                    "revision": 3,
                    "status": "deployed",
                }
            )
        if arguments[:2] == ("get", "values"):
            return json.dumps(self.values)
        if arguments[:2] == ("get", "manifest"):
            return rendered(self.tag)
        assert arguments[0] == "upgrade"
        tag = self.tag
        for i, argument in enumerate(arguments):
            if argument == "--set-string" and arguments[i + 1].startswith("image.tag="):
                tag = arguments[i + 1].split("=", 1)[1]
        if "--dry-run=server" in arguments:
            return json.dumps(
                {
                    "chart": {"metadata": {"name": "shop"}},
                    "manifest": rendered(tag, secret="anders-0815"),
                    "hooks": self.hooks,
                }
            )
        self.changes.append(("upgrade", arguments))
        self.tag = tag
        item = self.objects[("deployments.apps", "web", "shop")]
        item["spec"]["template"]["spec"]["containers"][0]["image"] = f"ghcr.io/team/shop:{tag}"
        self._roll(item, f"ghcr.io/team/shop:{tag}")
        return json.dumps({"version": 4})

    def _roll(self, item, image):
        item["metadata"]["generation"] = 2
        now = dt.datetime.now(dt.UTC)
        if self.outcome == "good":
            item["status"] = {
                "observedGeneration": 2,
                "replicas": 2,
                "updatedReplicas": 2,
                "availableReplicas": 2,
            }
            self.pods = [pod("shop-b", image, now)]
        else:
            item["status"] = {
                "observedGeneration": 2,
                "replicas": 3,
                "updatedReplicas": 1,
                "availableReplicas": 2,
            }
            self.pods.append(pod("shop-b", image, now, waiting=self.outcome))


@pytest.fixture
def fake(monkeypatch):
    found = FakeCluster()
    monkeypatch.setattr(plans, "writer_for", found.writer)
    monkeypatch.setattr(run, "POLL", 0.01)
    return found


def snapshot(owner=None, image=OLD):
    return ClusterSnapshot(
        id="7",
        version="v1.37.4",
        owners={APP: owner or Owner()},
        images=[
            Image(
                name=image, digest="ghcr.io/team/shop@sha256:1", platform="linux/amd64", apps=[APP]
            )
        ],
    )


HELM_OWNER = Owner(tool="Helm", kind="Release", name="web/shop", chart="shop-1.0.0")


def save(database, found, at=None):
    at = at or dt.datetime.now(dt.UTC)
    database.add_snapshot("prod", service.CLUSTER, at, found.model_dump(mode="json"))


@pytest.fixture
def setup(workspace, registry, fake):
    clusters.add(
        workspace, Cluster(name="prod", kubeconfig="/kc", context="prod", id="7", helm=True)
    )
    database = registry.database(workspace)
    save(database, snapshot())
    yield workspace, database, registry.trust(workspace)
    database.close()


def make(setup, **more):
    workspace, database, trust = setup
    more.setdefault("image", OLD)
    if more["image"]:
        more.setdefault("tag", "1.1")
    return plans.make(workspace, database, trust, cluster="prod", app=APP, **more)


def approved(setup, plan, typed=""):
    workspace, database, trust = setup
    checked = run.preflight(workspace, database, trust, plan)
    assert not checked.blocked, [str(c.text) for c in checked.blocked]
    return run.approve(workspace, database, checked, typed_name=typed)


# --- plans ----------------------------------------------------------------------


def test_a_plain_workload_gets_a_patch_that_the_cluster_works_out(setup, fake):
    plan = make(setup)
    assert plan.way == "kubectl" and plan.executable, plan.problem
    changed = [line for line in plan.diff.splitlines() if line[:1] in "+-"]
    assert changed[2:] == [f"-        image: {OLD}", f"+        image: {NEW}"], plan.diff
    assert plan.patch == {
        "spec": {"template": {"spec": {"containers": [{"name": "shop", "image": NEW}]}}}
    }
    assert [str(w) for w in plan.workloads] == ["Deployment web/shop"]
    assert "resourceVersion" not in plan.diff, "what the cluster writes itself is left out"
    assert "Deploying web/shop again" in str(plan.gaps[0])
    assert fake.changes == [], "a dry run changes nothing"
    assert plans.load(setup[1], plan.id) == plan


def test_files_applied_with_kubectl_are_named(setup, fake):
    annotations = {"kubectl.kubernetes.io/last-applied-configuration": "{}"}
    fake.objects[("deployments.apps", "web", "shop")] = deployment(annotations=annotations)
    plan = make(setup)
    assert "applying them again undoes the change" in str(plan.gaps[0])


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        ("ArgoCD", "ArgoCD manages web/shop. It is changed by merge request."),
        ("unclear", "It is unclear who manages web/shop, so there is no plan."),
        ("k3s", "k3s manages web/shop and would undo the change."),
    ],
)
def test_others_are_not_changed_directly(setup, tool, expected):
    save(setup[1], snapshot(Owner(tool=tool, name="x/y")))
    plan = make(setup)
    assert str(plan.problem) == expected and not plan.executable


def test_wrong_tags_and_images(setup):
    assert str(make(setup, tag="1.0").problem) == "The image already has this tag."
    assert str(make(setup, tag="no good").problem) == "no good is not a valid tag."
    assert str(make(setup, image="nginx:1").problem) == "nginx:1 does not run in web/shop."


def test_a_helm_release_gets_its_tag_by_value_and_no_secret_is_kept(setup, fake):
    save(setup[1], snapshot(HELM_OWNER))
    plan = make(setup, source="https://charts.example.org")
    assert plan.way == "helm" and plan.executable, plan.problem
    assert plan.values == ["image.tag=1.1"] and plan.chart == "shop" and plan.version == "1.0.0"
    assert f"+      - image: {NEW}" in plan.diff, plan.diff
    assert plan.secrets == ["Secret web/shop-login"]
    stored = json.dumps(setup[1].cluster_plan(plan.id))
    assert SECRET not in stored and "anders-0815" not in stored, "secrets stay out"
    assert "Secrets are neither shown nor compared" in str(plan.gaps[0])
    upgrade = next(call for call in fake.calls if call[0] == "upgrade")
    assert upgrade[:6] == (
        "upgrade",
        "shop",
        "shop",
        "--repo",
        "https://charts.example.org",
        "--version",
    )
    assert "--hide-secret" in upgrade and "--reset-then-reuse-values" in upgrade


def test_a_new_chart_version_and_its_hooks(setup, fake):
    save(setup[1], snapshot(HELM_OWNER))
    fake.hooks = [
        {"name": "migrate", "events": ["pre-upgrade"]},
        {"name": "smoke", "events": ["test"]},
    ]
    plan = make(setup, image="", version="1.2.0", source="oci://registry.example.org/charts/shop")
    upgrade = next(call for call in fake.calls if call[0] == "upgrade")
    assert upgrade[:5] == (
        "upgrade",
        "shop",
        "oci://registry.example.org/charts/shop",
        "--version",
        "1.2.0",
    )
    assert plan.hooks == ["migrate"]
    assert str(plan.problem) == "The dry run changes nothing."


def test_helm_needs_permission_and_a_source(setup, workspace):
    save(setup[1], snapshot(HELM_OWNER))
    assert "Where the chart shop comes from is not known" in str(make(setup).problem)
    assert "is no address" in str(make(setup, source="charts.example.org").problem)
    clusters.remove(workspace, "prod")
    clusters.add(workspace, Cluster(name="prod", kubeconfig="/kc", context="prod", id="7"))
    assert str(make(setup, source="https://x").problem).startswith("Helm is not allowed for prod.")


def test_the_last_source_of_a_release_is_offered(setup):
    save(setup[1], snapshot(HELM_OWNER))
    make(setup, source="https://charts.example.org")
    assert plans.last_source(setup[1], "prod", "web/shop") == "https://charts.example.org"
    assert plans.last_source(setup[1], "prod", "web/other") == ""


def test_after_a_failed_change_the_tag_in_the_workload_is_replaced(setup, fake):
    fake.objects[("deployments.apps", "web", "shop")] = deployment(image="ghcr.io/team/shop:9.9")
    plan = make(setup)
    changed = [line for line in plan.diff.splitlines() if line[:1] in "+-"]
    assert changed[2:] == ["-        image: ghcr.io/team/shop:9.9", f"+        image: {NEW}"]
    save(setup[1], snapshot(HELM_OWNER))
    fake.values["image"]["tag"] = "9.9"
    assert make(setup, source="https://charts.example.org").values == ["image.tag=1.1"]


def test_values_that_set_an_image():
    values = {
        "image": {"repository": "ghcr.io/team/shop", "tag": "1.0"},
        "worker": {
            "image": {"registry": "docker.io", "repository": "library/nginx", "tag": "v1.27"}
        },
        "sidecar": {"image": "ghcr.io/team/shop:1.0"},
        "fallback": {"image": {"repository": "ghcr.io/team/shop"}},
        "with.dot": {"image": {"repository": "ghcr.io/team/shop", "tag": "1.0"}},
    }
    assert sorted(plans.image_paths(values, "ghcr.io/team/shop:1.0", "")) == [
        ("image.tag", False),
        ("sidecar.image", True),
        ("with\\.dot.image.tag", False),
    ]
    assert ("fallback.image.tag", False) in list(
        plans.image_paths(values, "ghcr.io/team/shop:1.0", "1.0")
    )
    assert list(plans.image_paths(values, "nginx:1.27", "")) == [("worker.image.tag", False)]


# --- checks -----------------------------------------------------------------------


def test_locks_windows_and_rights_block(setup, fake, workspace):
    plan = make(setup)
    path = workspace.root / "policies.yaml"
    path.write_text("version: 1\nlocks:\n  - hosts: [prod]\n    reason: Messe\n")
    workspace_, database, trust = setup
    checked = run.preflight(workspace_, database, trust, plan)
    assert [str(c.text) for c in checked.blocked] == ["The cluster is locked: Messe"]
    clock = (dt.datetime.now().astimezone() + dt.timedelta(hours=3)).strftime("%H:00")
    later = (dt.datetime.now().astimezone() + dt.timedelta(hours=4)).strftime("%H:00")
    path.write_text(
        f"version: 1\nmaintenance_windows:\n  - hosts: [all]\n    reason: nachts\n"
        f'    start: "{clock}"\n    end: "{later}"\n'
    )
    fake.denied = {("patch", "deployments.apps")}
    checked = run.preflight(workspace_, database, trust, plan)
    names = {c.name for c in checked.blocked}
    assert names == {"window", "rights"}
    assert "patch deployments.apps" in str(
        next(c.text for c in checked.blocked if c.name == "rights")
    )
    assert "policies.yaml names unknown" not in json.dumps(checked.model_dump(mode="json"))


def test_a_workload_that_is_not_available_is_a_warning(setup, fake):
    plan = make(setup)
    fake.objects[("deployments.apps", "web", "shop")]["status"]["availableReplicas"] = 1
    checked = run.preflight(*setup, plan)
    state = next(c for c in checked.checks if c.name == "state")
    assert state.result is Result.WARNING and "1 available" in str(state.text)


# --- carrying it out --------------------------------------------------------------


def test_a_good_image_rolls_out(setup, fake):
    plan = make(setup)
    approval = approved(setup, plan)
    end = run.carry_out(*setup, approval.id)
    assert end.state == "done", end.reason
    body = fake.changes[0][1]
    assert body["metadata"] == {"resourceVersion": "5"}, "only valid for the checked object"
    entry = run.record(setup[1], approval.id)
    assert entry.applied and entry.rollout.ready and entry.end.state == "done"
    with pytest.raises(ChangeError, match="used already"):
        run.carry_out(*setup, approval.id)


def test_a_broken_image_stops_and_the_old_version_keeps_running(setup, fake):
    fake.outcome = "ImagePullBackOff"
    plan = make(setup)
    end = run.carry_out(*setup, approved(setup, plan).id)
    assert end.state == "failed"
    assert str(end.reason) == (
        "shop-b: ImagePullBackOff. The old version keeps running: 1 of 2 updated, 2 available"
    )
    assert len(fake.changes) == 1, "nothing is undone or tried again"


def test_another_diff_before_the_change_starts_nothing(setup, fake):
    plan = make(setup)
    approval = approved(setup, plan)
    changed = fake.objects[("deployments.apps", "web", "shop")]
    changed["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"] = "y"
    end = run.carry_out(*setup, approval.id)
    assert end.state == "failed" and fake.changes == []
    assert "another diff" in json.dumps(end.model_dump(mode="json"))


def test_a_helm_upgrade_rolls_out_and_the_protocol_has_no_secret(setup, fake):
    save(setup[1], snapshot(HELM_OWNER))
    plan = make(setup, source="https://charts.example.org")
    approval = approved(setup, plan)
    end = run.carry_out(*setup, approval.id)
    assert end.state == "done", end.reason
    kind, arguments = fake.changes[0]
    assert kind == "upgrade" and "--dry-run=server" not in arguments and "--wait" not in arguments
    assert run.record(setup[1], approval.id).applied.revision == 4
    written = json.dumps([entry[3] for entry in setup[1].entries(approval.id)])
    assert SECRET not in written and "anders-0815" not in written


def test_production_needs_the_name(setup, workspace):
    config = workspaces.load(workspace.root).config
    file = YamlFile(workspace.root / "workspace.yaml")
    file.data["production"] = True
    file.save()
    plan = make(setup)
    checked = run.preflight(*setup, plan)
    with pytest.raises(ChangeError, match="has to be typed"):
        run.approve(setup[0], setup[1], checked, typed_name="")
    assert run.approve(setup[0], setup[1], checked, typed_name=config.name)


def test_a_waiting_that_was_cut_off_is_finished_later(setup, fake):
    workspace, database, trust = setup
    plan = make(setup)
    approval = approved(setup, plan)
    where = run.place("prod")
    database.add_entry(approval.id, run.STARTED, where, dt.datetime.now(dt.UTC), {})
    database.add_entry(approval.id, run.APPLIED, where, dt.datetime.now(dt.UTC), {})
    fake._roll(fake.objects[("deployments.apps", "web", "shop")], NEW)
    fake.objects[("deployments.apps", "web", "shop")]["spec"]["template"]["spec"]["containers"][0][
        "image"
    ] = NEW
    assert run.follow(workspace, database, trust) == [approval.id]
    assert run.record(database, approval.id).end.state == "done"
    save(database, snapshot(image=NEW))
    other = approved(setup, make(setup, image=NEW, tag="1.2"))
    database.add_entry(other.id, run.STARTED, where, dt.datetime.now(dt.UTC), {})
    assert run.follow(workspace, database, trust) == [other.id]
    assert "Whether it arrived is not known" in str(run.record(database, other.id).end.reason)
