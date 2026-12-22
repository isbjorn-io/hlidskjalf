# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811
"""Servers that are nodes: found, checked, drained before the update and uncordoned afterwards."""

from __future__ import annotations

import copy
import datetime as dt

import pytest
from hlidskjalf_core.change import approval, protocol
from hlidskjalf_core.change.models import Check, Result
from hlidskjalf_core.cluster import clusters, service
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.models import ClusterSnapshot, Node
from hlidskjalf_core.errors import ChangeError, ClusterError
from hlidskjalf_core.nodes import drain
from hlidskjalf_core.nodes.models import Drained, NodeRef
from hlidskjalf_core.text import Text
from test_change import approved, cleared, database, direct, server
from test_rollout import carry_out, fine, plan_of, servers

__all__ = ["database", "direct", "server", "servers"]  # fixtures

REF = NodeRef(cluster="prod", cluster_id="7", node="n2", nodes=3)


def node(name, unschedulable=False, ready=True, cpu="2", memory="4Gi"):
    return {
        "metadata": {"name": name},
        "spec": {"unschedulable": unschedulable} if unschedulable else {},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "allocatable": {"cpu": cpu, "memory": memory},
        },
    }


def pod(
    name, on="n2", owner="ReplicaSet", owner_name="web-5c9", labels=None, volumes=(), cpu="100m"
):
    meta = {
        "name": name,
        "namespace": "shop",
        "labels": labels or {"app": "web", "pod-template-hash": "5c9"},
    }
    if owner:
        meta["ownerReferences"] = [{"kind": owner, "name": owner_name, "controller": True}]
    containers = [{"name": "c", "resources": {"requests": {"cpu": cpu, "memory": "128Mi"}}}]
    return {
        "metadata": meta,
        "spec": {"nodeName": on, "containers": containers, "volumes": list(volumes)},
        "status": {"phase": "Running"},
    }


class FakeKube:
    def __init__(self):
        self.nodes = [node("n1"), node("n2"), node("n3")]
        self.pods = [
            pod("web-a"),
            pod("web-b", on="n1"),
            pod("agent", owner="DaemonSet", owner_name="agent"),
        ]
        self.budgets: list = []
        self.claims: list = []
        self.volumes: list = []
        self.denied: set = set()
        self.calls: list = []
        self.stuck = False
        self.workloads = {"web": {"spec": {"replicas": 2}, "status": {"availableReplicas": 2}}}

    def writer(self, *_, **__):
        return self

    def get(self, what, *arguments):
        if what.startswith("nodes/"):
            return copy.deepcopy(next(n for n in self.nodes if n["metadata"]["name"] == what[6:]))
        if what == "persistentvolumes" and ("list", "persistentvolumes") in self.denied:
            raise ClusterError("A permission is missing in the cluster: {reason}", reason="pv")
        items = {
            "nodes": self.nodes,
            "pods": self.pods,
            "poddisruptionbudgets.policy": self.budgets,
            "persistentvolumeclaims": self.claims,
            "persistentvolumes": self.volumes,
        }.get(what)
        if items is None:
            name = arguments[-1].removeprefix("metadata.name=")
            items = [self.workloads[name]] if name in self.workloads else []
        return {"items": copy.deepcopy(items)}

    def can(self, verb, what, namespace=""):
        return (verb, what) not in self.denied

    def run(self, *arguments, **_):
        self.calls.append(arguments[:2])
        for each in self.nodes:
            if each["metadata"]["name"] == arguments[1]:
                each["spec"]["unschedulable"] = arguments[0] == "cordon"

    def drain(self, name, seconds):
        self.calls.append(("drain", name))
        if self.stuck:
            raise ClusterError("The cluster does not answer.", kind="timeout")
        self.pods = [p for p in self.pods if p["spec"]["nodeName"] != name]


@pytest.fixture
def kube(monkeypatch):
    found = FakeKube()
    monkeypatch.setattr(drain, "writer", found.writer)
    monkeypatch.setattr(drain, "POLL", 0.0)
    return found


def found(kube, **more):
    return list(
        drain.checks(more.pop("workspace", None), REF, Trust(None), dt.datetime.now(dt.UTC))
    )


@pytest.fixture
def quiet(monkeypatch):
    """No policies.yaml to read."""
    monkeypatch.setattr(drain, "_cluster_rules", lambda *_: iter(()))


def texts(results, result=None):
    return [str(text) for got, text in results if result is None or got is result]


# --- which node ---------------------------------------------------------------------


def test_a_server_is_found_by_name_or_address(workspace, database, monkeypatch):
    from hlidskjalf_core import inventory
    from hlidskjalf_core.inventory import Host

    clusters.add(workspace, Cluster(name="prod", kubeconfig="/kc", context="prod", id="7"))
    nodes = [
        Node(name="n1", addresses=["10.0.0.1"]),
        Node(name="n2.example.org", addresses=["10.0.0.2"]),
    ]
    snapshot = ClusterSnapshot(id="7", nodes=nodes)
    database.add_snapshot(
        "prod", service.CLUSTER, dt.datetime.now(dt.UTC), snapshot.model_dump(mode="json")
    )
    hosts = [
        Host(name="n2", address="", user="", port=None, groups=()),
        Host(name="db", address="10.0.0.1", user="", port=None, groups=()),
        Host(name="mail", address="10.9.9.9", user="", port=None, groups=()),
    ]
    monkeypatch.setattr(inventory, "read_hosts", lambda _: hosts)
    assert drain.find(workspace, database, "n2") == NodeRef(
        cluster="prod", cluster_id="7", node="n2.example.org", nodes=2
    )
    assert drain.find(workspace, database, "db").node == "n1"
    assert drain.find(workspace, database, "mail") is None


def test_the_same_match_without_reading_anything():
    nodes = [Node(name="n1", addresses=["10.0.0.1"]), Node(name="n2", addresses=["10.0.0.2"])]
    state = service.State("prod", dt.datetime.now(dt.UTC), ClusterSnapshot(id="7", nodes=nodes))
    assert drain.match("n1.example.org", "", {"prod": state}).node == "n1"
    assert drain.match("db", "10.0.0.2", {"prod": state}).node == "n2"
    assert drain.match("n1", "10.0.0.2", {"prod": state}) is None, "two would fit"
    assert drain.match("mail", "", {"prod": state}) is None


# --- checks -------------------------------------------------------------------------


def test_a_node_that_can_be_drained(kube, quiet):
    assert texts(found(kube)) == ["n2 can be drained."]


def test_budgets_block_or_warn(kube, quiet):
    kube.budgets = [
        {
            "metadata": {"name": "all", "namespace": "shop"},
            "spec": {"selector": {"matchLabels": {"app": "web"}}},
            "status": {"expectedPods": 2, "desiredHealthy": 2, "disruptionsAllowed": 0},
        }
    ]
    assert texts(found(kube), Result.BLOCKED) == [
        "The PodDisruptionBudget shop/all allows no pod to be evicted: 2 of 2 must stay."
    ]
    kube.budgets[0]["status"] = {"expectedPods": 3, "desiredHealthy": 2, "disruptionsAllowed": 0}
    assert texts(found(kube), Result.WARNING) == [
        "The PodDisruptionBudget shop/all allows no eviction right now. drain waits for it "
        "up to 5 minutes."
    ]
    kube.budgets[0]["spec"]["selector"] = {"matchLabels": {"app": "other"}}
    assert texts(found(kube)) == ["n2 can be drained."]


def test_pods_that_lose_something_are_named(kube, quiet):
    kube.pods += [
        pod("lonely", owner=None),
        pod("cache-1", owner_name="cache-5c9", volumes=[{"name": "tmp", "emptyDir": {}}]),
        pod("cache-2", owner_name="cache-5c9", volumes=[{"name": "tmp", "emptyDir": {}}]),
        pod(
            "db-0",
            owner="StatefulSet",
            owner_name="db",
            volumes=[{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}],
        ),
    ]
    kube.claims = [
        {"metadata": {"name": "data", "namespace": "shop"}, "spec": {"volumeName": "pv-1"}}
    ]
    affinity = {
        "required": {
            "nodeSelectorTerms": [
                {
                    "matchExpressions": [
                        {"key": "kubernetes.io/hostname", "operator": "In", "values": ["n2"]}
                    ]
                }
            ]
        }
    }
    kube.volumes = [{"metadata": {"name": "pv-1"}, "spec": {"nodeAffinity": affinity}}]
    assert texts(found(kube), Result.WARNING) == [
        "shop/lonely has no controller. The pod is deleted and does not come back.",
        "The data of Deployment shop/cache in emptyDir is lost.",
        "StatefulSet shop/db keeps its data on the node and waits until it is back.",
    ]
    kube.denied = {("list", "persistentvolumes")}
    assert (
        "Whether volumes are bound to the node is not known"
        in texts(found(kube), Result.UNKNOWN)[0]
    )


def test_room_on_the_other_nodes(kube, quiet):
    kube.nodes = [node("n1", cpu="200m"), node("n2"), node("n3", unschedulable=True)]
    kube.pods += [pod("big", cpu="1500m")]
    assert texts(found(kube), Result.WARNING) == [
        "The other nodes may lack room: 1.6 CPU and 256 MiB are requested, 0.1 CPU and "
        "3968 MiB are free."
    ]


def test_one_node_and_missing_rights(kube, quiet):
    kube.nodes = [node("n2")]
    kube.denied = {("create", "pods/eviction")}
    assert texts(found(kube)) == [
        "Permissions are missing for drain: create pods/eviction",
        "The cluster has only this node. There is no drain, and everything in it stops while "
        "the node restarts.",
    ]


def test_a_lock_on_the_cluster_blocks(kube, workspace):
    clusters.add(workspace, Cluster(name="prod", kubeconfig="/kc", context="prod", id="7"))
    (workspace.root / "policies.yaml").write_text(
        "version: 1\nlocks:\n  - {hosts: [prod], reason: Messe}\n"
    )
    assert texts(found(kube, workspace=workspace), Result.BLOCKED) == [
        "The cluster is locked: Messe"
    ]


# --- drain and back -----------------------------------------------------------------


def test_drain_and_back(kube):
    drained = drain.drain(None, REF, Trust(None))
    assert kube.calls == [("cordon", "n2"), ("drain", "n2")]
    assert drained.workloads == ["Deployment shop/web"] and not drained.was_cordoned
    kube.workloads["web"]["status"]["availableReplicas"] = 1
    with pytest.raises(ChangeError, match="these do not run fully again: Deployment shop/web"):
        drain.back(None, REF, Trust(None), drained, wait=dt.timedelta(0))
    assert kube.calls[-1] == ("uncordon", "n2")
    kube.workloads["web"]["status"]["availableReplicas"] = 2
    drain.back(None, REF, Trust(None), drained)


def test_after_a_restart_only_a_new_boot_counts(kube, monkeypatch):
    kube.nodes[1]["status"]["nodeInfo"] = {"bootID": "old"}
    drained = drain.drain(None, REF, Trust(None))
    assert drained.boot == "old"
    with pytest.raises(ChangeError, match="did not get ready again"):
        drain.back(None, REF, Trust(None), drained, wait=dt.timedelta(0), rebooted=True)
    real, answers = kube.get, iter([False, False, True])

    def get(what, *arguments):
        # The API is away while the node restarts, then it reports the new boot.
        if what == "nodes/n2" and not next(answers, True):
            raise ClusterError("The cluster does not answer.", kind="timeout")
        kube.nodes[1]["status"]["nodeInfo"] = {"bootID": "new"}
        return real(what, *arguments)

    monkeypatch.setattr(kube, "get", get)
    drain.back(None, REF, Trust(None), drained, rebooted=True)
    assert kube.calls[-1] == ("uncordon", "n2")


def test_a_stuck_drain_leaves_the_node_cordoned(kube):
    kube.stuck = True
    with pytest.raises(ChangeError, match="n2 could not be drained and stays cordoned"):
        drain.drain(None, REF, Trust(None))
    assert kube.calls == [("cordon", "n2"), ("drain", "n2")]
    assert kube.nodes[1]["spec"]["unschedulable"]


def test_a_node_that_was_cordoned_before_stays_so(kube):
    kube.nodes[1]["spec"]["unschedulable"] = True
    drained = drain.drain(None, REF, Trust(None))
    drain.back(None, REF, Trust(None), drained)
    assert ("uncordon", "n2") not in kube.calls


def test_a_node_that_does_not_get_ready_stays_cordoned(kube):
    drained = drain.drain(None, REF, Trust(None))
    kube.nodes[1]["status"]["conditions"][0]["status"] = "False"
    with pytest.raises(ChangeError, match="did not get ready again"):
        drain.back(None, REF, Trust(None), drained, wait=dt.timedelta(0))
    assert ("uncordon", "n2") not in kube.calls


def test_one_node_is_not_drained(kube):
    one = REF.model_copy(update={"nodes": 1})
    drained = drain.drain(None, one, Trust(None))
    assert drained.skipped
    drain.back(None, one, Trust(None), drained)
    assert kube.calls == [], "neither cordoned nor uncordoned"


# --- in the rollout -------------------------------------------------------------------


@pytest.fixture
def nodes(monkeypatch):
    """Records what happens to the nodes. `stuck` names nodes whose drain fails."""
    seen, stuck = [], set()

    def drained(workspace, ref, trust, done, cancel=None):
        seen.append(("drain", ref.node))
        if ref.node in stuck:
            raise ChangeError(
                "{node} could not be drained and stays cordoned: {reason}",
                node=ref.node,
                reason="PDB",
            )
        return None

    def back(workspace, ref, trust, done, cancel=None, rebooted=False):
        seen.append(("back", ref.node))

    monkeypatch.setattr(drain, "prepare", lambda *_: Drained(workloads=["Deployment shop/web"]))
    monkeypatch.setattr(drain, "empty", drained)
    monkeypatch.setattr(drain, "back", back)
    return seen, stuck


def node_plan(host):
    ref = NodeRef(cluster="prod", cluster_id="7", node=f"node-{host}", nodes=3)
    return plan_of(host).model_copy(update={"node": ref})


def test_nodes_are_drained_before_and_uncordoned_after_their_update(
    workspace, database, servers, nodes
):
    seen, _ = nodes
    a, b = node_plan("a"), node_plan("b")
    name, progress = approved(workspace, database, a, b), []
    assert carry_out(workspace, database, name, progress, trust=Trust(None)).state == "done"
    assert seen == [
        ("drain", "node-a"),
        ("back", "node-a"),
        ("drain", "node-b"),
        ("back", "node-b"),
    ]
    phases = [p.phase for p in progress if p.host == "a" and p.phase != "updating"]
    assert phases == [
        "checking",
        "checked",
        "draining",
        "following_up",
        "followed_up",
        "uncordoning",
    ]
    assert protocol.cordoned(database) == []


def test_a_stuck_drain_stops_before_the_update(workspace, database, servers, nodes):
    seen, stuck = nodes
    stuck.add("node-a")
    name = approved(workspace, database, node_plan("a"), node_plan("b"))
    end = carry_out(workspace, database, name, trust=Trust(None))
    assert end.state == "failed" and "node-a could not be drained" in str(end.reason)
    assert servers.started() == [] and seen == [("drain", "node-a")]
    assert [n for _, n, _ in protocol.cordoned(database)] == ["node-a"], "known from the start"


def test_a_failed_follow_up_leaves_the_node_cordoned(workspace, database, servers, nodes):
    seen, _ = nodes
    a = node_plan("a")
    servers.follow_ups["a"] = fine(a, services=Result.FAILED)
    name = approved(workspace, database, a, node_plan("b"))
    assert carry_out(workspace, database, name, trust=Trust(None)).state == "failed"
    assert seen == [("drain", "node-a")]
    [(cluster, named, _)] = protocol.cordoned(database)
    assert (cluster, named) == ("prod", "node-a")


def test_without_access_to_the_cluster_nothing_starts(workspace, database, servers, nodes):
    name = approved(workspace, database, node_plan("a"))
    end = carry_out(workspace, database, name)
    assert end.state == "failed" and "the cluster cannot be reached" in str(end.reason)
    assert servers.started() == []


def test_a_node_plan_needs_the_node_check(workspace, database):
    assert node_plan("a").checks[-1] == "node"
    assert "node" not in plan_of("a").checks


def test_cordoned_nodes_stay_visible_until_a_look_finds_them_free(
    workspace, database, servers, nodes
):
    from hlidskjalf_core.nodes import left

    a = node_plan("a")
    servers.follow_ups["a"] = fine(a, services=Result.FAILED)
    carry_out(workspace, database, approved(workspace, database, a), trust=Trust(None))
    clusters.add(workspace, Cluster(name="prod", kubeconfig="/kc", context="prod", id="7"))
    assert [n for _, n, _ in left.cordoned(workspace, database)] == ["node-a"]

    def look(cordoned):
        snapshot = ClusterSnapshot(id="7", nodes=[Node(name="node-a", cordoned=cordoned)])
        now = dt.datetime.now(dt.UTC)
        database.add_snapshot("prod", service.CLUSTER, now, snapshot.model_dump(mode="json"))

    look(True)
    assert [n for _, n, _ in left.cordoned(workspace, database)] == ["node-a"]
    look(False)
    assert left.cordoned(workspace, database) == []


def test_what_moves_from_one_node_to_the_next_needs_no_new_approval(
    workspace, database, servers, nodes
):
    a, b, c = node_plan("a"), node_plan("b"), plan_of("c")
    moved = Text("The data of {name} in emptyDir is lost.", name="Deployment shop/web")
    unknown = Text("The data of {name} in emptyDir is lost.", name="Deployment shop/new")

    def shown(given, *texts):
        found = cleared(given)
        found.checks += [Check(name="node", result=Result.WARNING, text=t) for t in texts]
        return found

    for given in (a, b, c):
        database.add_plan(given.id, given.host, given.created_at, given.model_dump(mode="json"))
    name = approval.approve(workspace, database, [shown(a, moved), shown(b), cleared(c)]).id
    assert approval.plan_for(workspace, database, name, "b", shown(b, moved)) == b
    with pytest.raises(ChangeError, match="needs a new approval"):
        approval.plan_for(workspace, database, name, "b", shown(b, unknown))
    other = b.model_copy(
        update={"id": "x" * 32, "node": b.node.model_copy(update={"cluster": "test"})}
    )
    database.add_plan(other.id, "b", other.created_at, other.model_dump(mode="json"))
    name = approval.approve(workspace, database, [shown(a, moved), shown(other)]).id
    with pytest.raises(ChangeError, match="needs a new approval"):
        approval.plan_for(workspace, database, name, "b", shown(other, moved))


def test_a_single_node_shows_no_drain(workspace, database, servers, nodes, monkeypatch):
    monkeypatch.setattr(drain, "prepare", lambda *_: Drained(skipped=True))
    name, progress = approved(workspace, database, node_plan("a")), []
    assert carry_out(workspace, database, name, progress, trust=Trust(None)).state == "done"
    phases = {p.phase for p in progress}
    assert not phases & {"draining", "uncordoning"}
    assert protocol.cordoned(database) == []
