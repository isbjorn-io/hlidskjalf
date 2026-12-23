# SPDX-License-Identifier: Apache-2.0
"""What is read from a cluster, and that every rule can say green, yellow, red and unknown."""

import datetime as dt
import json
import os
import threading
from pathlib import Path

import pytest
from hlidskjalf_core.cluster import clusters, connection, health, service
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.command import Cancelled
from hlidskjalf_core.cluster.connection import Identity
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.cluster.models import KEPT, ClusterSnapshot
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.rating.clusters import RULES, evaluate
from hlidskjalf_core.rating.thresholds import Level, Thresholds
from hlidskjalf_core.unchecked import unknown

NOW = dt.datetime.now(dt.UTC)
GREEN, YELLOW, RED = Level.GREEN, Level.YELLOW, Level.RED
UNKNOWN, NOTHING = Level.UNKNOWN, Level.NOTHING
ENTRY = Context("ctx", "https://10.0.0.1:6443")
FOUND = Identity("id", "v1.37.4+k3s1", "v1.36.7")


def ago(**delta):
    return (NOW - dt.timedelta(**delta)).isoformat(timespec="seconds").replace("+00:00", "Z")


def ahead(**delta):
    return ago(**{key: -value for key, value in delta.items()})


def meta(name, **more):
    return {"name": name, "namespace": "a", "creationTimestamp": ago(days=3), "uid": name, **more}


def conditions(**states):
    return [
        {"type": key, "status": str(value), "lastTransitionTime": ago(hours=1)}
        for key, value in states.items()
    ]


def node(name="n1", ready="True", cordoned=False, labels=None, **pressure):
    info = {"kubeletVersion": "v1.37.4", "architecture": "arm64"}
    status = {"conditions": conditions(Ready=ready, **pressure), "nodeInfo": info}
    spec = {"unschedulable": True} if cordoned else {}
    return {"metadata": {"name": name, "labels": labels or {}}, "spec": spec, "status": status}


def workload(kind="Deployment", wanted=2, available=2, name="web", **more):
    if kind == "DaemonSet":
        status = {"desiredNumberScheduled": wanted, "numberAvailable": available}
        return {"kind": kind, "metadata": meta(name, **more), "spec": {}, "status": status}
    # Kubernetes leaves the field out if it is 0.
    status = {"availableReplicas": available} if available else {}
    spec = {"replicas": wanted}
    return {"kind": kind, "metadata": meta(name, **more), "spec": spec, "status": status}


def container(state=None, restarts=0, crashed=None):
    last = {"terminated": {"exitCode": 1, "finishedAt": crashed}} if crashed else {}
    state = state or {"running": {}}
    return {"image": "app:1", "state": state, "restartCount": restarts, "lastState": last}


def waiting(reason, restarts=0):
    return container({"waiting": {"reason": reason}}, restarts)


def pod(*containers, phase="Running", ready="True", init=(), claim=None, status=None, **more):
    volumes = [{"persistentVolumeClaim": {"claimName": claim}}] if claim else []
    found = {
        "phase": phase,
        "conditions": conditions(Ready=ready, PodScheduled="True"),
        "containerStatuses": list(containers) or [container()],
        "initContainerStatuses": list(init),
        **(status or {}),
    }
    return {"metadata": meta("p", **more), "spec": {"volumes": volumes}, "status": found}


def of_job(name="j"):
    return {"ownerReferences": [{"kind": "Job", "name": name, "uid": name}]}


def job(result, name="j", cron=None, **created):
    owner = {"ownerReferences": [{"kind": "CronJob", "name": "c", "uid": cron}]} if cron else {}
    if created:
        owner["creationTimestamp"] = ago(**created)
    status = {"conditions": conditions(**{result: True})} if result else {}
    return {"metadata": meta(name, **owner), "status": status}


def claim(phase, name="c", **created):
    more = {"creationTimestamp": ago(**created)} if created else {}
    return {"metadata": meta(name, **more), "status": {"phase": phase}}


def argo(sync="Synced", health="Healthy", **more):
    status = {"sync": {"status": sync}, "health": {"status": health}, **more}
    return {"kind": "Application", "metadata": meta("app"), "spec": {}, "status": status}


def flux(ready="True", kind="Kustomization", **spec):
    status = {"conditions": conditions(Ready=ready)} if ready else {}
    return {"kind": kind, "metadata": meta("app"), "spec": spec, "status": status}


def certificate(ready="True", **status):
    status["conditions"] = conditions(Ready=ready)
    status["conditions"][0]["message"] = "no issuer"
    return {"metadata": meta("tls"), "spec": {}, "status": status}


ARGO, KUSTOMIZE = health._ARGO, health._FLUX[0]
TLS = health._CERTIFICATES


class Kubectl:
    """Answers with what a test wants. Anything else is an empty list."""

    def __init__(self, **answers):
        self.answers = {ARGO: "absent", TLS: "absent", **dict.fromkeys(health._FLUX, "absent")}
        self.answers |= {"nodes": [node()]} | answers

    def get(self, what, *arguments):
        assert arguments == ("--all-namespaces",)
        answer = self.answers.get(what, [])
        if isinstance(answer, str):
            raise ClusterError("not possible: {reason}", kind=answer, reason=what)
        return {"items": answer}


@pytest.fixture(autouse=True)
def api_certificate(monkeypatch):
    ends = NOW + dt.timedelta(days=300)
    found = health.Certificate(name=health.API_CERTIFICATE, not_after=ends)
    monkeypatch.setattr(health, "_certificate", lambda _: found)


def snapshot(**answers):
    names = {"claims": "persistentvolumeclaims", "deployments": "deployments.apps"}
    names |= {"jobs": "jobs.batch", "daemonsets": "daemonsets.apps", "argo": ARGO}
    names |= {"flux": KUSTOMIZE, "tls": TLS, "sources": health._FLUX[2]}
    names |= {"charts": health._K3S_CHARTS, "cron": "cronjobs.batch"}
    kubectl = Kubectl(**{names.get(key, key): value for key, value in answers.items()})
    return health.collect(kubectl, FOUND, ENTRY)


def rate(rule, found, at=NOW, **limits):
    state = service.State("c", at, found)
    ratings = {r.rule: r for r in evaluate(state, Thresholds(**limits), NOW)}
    return ratings[rule]


def broken(kind="unreachable", template="broken"):
    return ClusterSnapshot(probe_mode="unreachable", error_kind=kind, error=service.Text(template))


CASES = {
    "reachable": [
        (GREEN, {}),
    ],
    "nodes": [
        (GREEN, {"nodes": [node(), node("n2", MemoryPressure="False")]}),
        (YELLOW, {"nodes": [node(cordoned=True)]}),
        (YELLOW, {"nodes": [node(DiskPressure="True")]}),
        (RED, {"nodes": [node(ready="False"), node("n2")]}),
        (RED, {"nodes": [node(ready="Unknown")]}),
        (UNKNOWN, {"nodes": []}),
        (UNKNOWN, {"nodes": "forbidden"}),
    ],
    "workloads": [
        (NOTHING, {}),
        (GREEN, {"deployments": [workload(), workload(wanted=0, available=0)]}),
        (YELLOW, {"deployments": [workload(available=1)]}),
        (YELLOW, {"daemonsets": [workload("DaemonSet", 3, 2)]}),
        (RED, {"deployments": [workload(available=0)]}),
        (RED, {"daemonsets": [workload("DaemonSet", 3, 0)]}),
        (UNKNOWN, {"deployments": "forbidden", "daemonsets": [workload("DaemonSet")]}),
        (RED, {"deployments": "forbidden", "daemonsets": [workload("DaemonSet", 3, 0)]}),
    ],
    "owners": [
        (NOTHING, {}),
        (GREEN, {"deployments": [workload()]}),
        (GREEN, {"deployments": [workload(labels={"objectset.rio.cattle.io/hash": "1"})]}),
        (YELLOW, {"deployments": [workload(labels={"app.kubernetes.io/managed-by": "Helm"})]}),
        (UNKNOWN, {"pods": "forbidden"}),
        (UNKNOWN, {"deployments": [workload()], "charts": "forbidden"}),
    ],
    "pods": [
        (NOTHING, {}),
        (GREEN, {"pods": [pod(), pod(phase="Succeeded", ready="False")]}),
        (GREEN, {"pods": [pod(container(restarts=50, crashed=ago(hours=2)))]}),
        (GREEN, {"pods": [pod(container(restarts=1, crashed=ago(minutes=5)))]}),
        (YELLOW, {"pods": [pod(container(restarts=3, crashed=ago(minutes=5)))]}),
        (RED, {"pods": [pod(container(restarts=10, crashed=ago(minutes=5)))]}),
        (RED, {"pods": [pod(waiting("CrashLoopBackOff", 2))]}),
        (RED, {"pods": [pod(container({"terminated": {"exitCode": 1}}, 2))]}),
        (RED, {"pods": [pod(waiting("ErrImagePull"), phase="Pending")]}),
        (RED, {"pods": [pod(waiting("PodInitializing"), init=[waiting("ImagePullBackOff")])]}),
        (RED, {"pods": [pod(waiting("CreateContainerConfigError"), phase="Pending")]}),
        (YELLOW, {"pods": [pod(ready="False")]}),
        (YELLOW, {"pods": [pod(status={"conditions": conditions(PodScheduled="False")})]}),
        (YELLOW, {"pods": [pod(phase="Failed", status={"reason": "Evicted"})]}),
        (YELLOW, {"pods": [pod(phase="Unknown")]}),
        (YELLOW, {"pods": [pod(deletionTimestamp=ago(hours=2))]}),
        (GREEN, {"pods": [pod(deletionTimestamp=ago(minutes=2))]}),
        (GREEN, {"pods": [pod(phase="Failed", **of_job())], "jobs": [job("Complete")]}),
        (YELLOW, {"pods": [pod(phase="Failed", **of_job())], "jobs": [job("Failed")]}),
        (UNKNOWN, {"pods": "forbidden"}),
        (UNKNOWN, {"pods": [pod()], "jobs": "forbidden"}),
    ],
    "volumes": [
        (NOTHING, {}),
        # Even if all are there, nobody knows how full they are.
        (UNKNOWN, {"claims": [claim("Bound")]}),
        (UNKNOWN, {"claims": [claim("Pending")]}),
        (YELLOW, {"claims": [claim("Pending")], "pods": [pod(claim="c")]}),
        (UNKNOWN, {"claims": [claim("Pending", minutes=1)], "pods": [pod(claim="c")]}),
        (RED, {"claims": [claim("Lost")]}),
        (UNKNOWN, {"claims": "forbidden"}),
    ],
    "certificates": [
        (GREEN, {}),
        (GREEN, {"tls": [certificate(notAfter=ahead(days=60))]}),
        # Replaced every few hours, as intended.
        (GREEN, {"tls": [certificate(notAfter=ahead(hours=20), renewalTime=ahead(hours=9))]}),
        (YELLOW, {"tls": [certificate(notAfter=ahead(days=15), renewalTime=ago(days=2))]}),
        (YELLOW, {"tls": [certificate("False")]}),
        (RED, {"tls": [certificate(notAfter=ahead(days=3))]}),
        (RED, {"tls": [certificate(notAfter=ago(days=3), renewalTime=ahead(days=1))]}),
        (UNKNOWN, {"tls": [certificate()]}),
        (UNKNOWN, {"tls": "forbidden"}),
    ],
    "gitops": [
        (NOTHING, {}),
        (GREEN, {"argo": [argo(), argo(health="Progressing")]}),
        (GREEN, {"flux": [flux(), flux("Unknown"), flux(None)]}),
        (YELLOW, {"argo": [argo("OutOfSync")]}),
        (YELLOW, {"argo": [argo(health="Missing")]}),
        (YELLOW, {"argo": [argo("Unknown")]}),
        (YELLOW, {"argo": [{**argo(), "status": {}}]}),
        (YELLOW, {"flux": [flux(suspend=True)]}),
        (RED, {"argo": [argo(health="Degraded")]}),
        (RED, {"flux": [flux("False")]}),
        # The application itself is fine, but gets nothing new any more.
        (RED, {"flux": [flux()], "sources": [flux("False", "GitRepository")]}),
        (UNKNOWN, {"argo": "forbidden"}),
    ],
}


@pytest.mark.parametrize(
    ("rule", "level", "answers"),
    [(rule, level, answers) for rule, cases in CASES.items() for level, answers in cases],
)
def test_rules(rule, level, answers):
    rating = rate(rule, snapshot(**answers))
    assert rating.level is level, [str(reason.text) for reason in rating.reasons]
    assert rating.reasons


@pytest.mark.parametrize(
    ("version", "level"),
    [("v1.99.0", UNKNOWN), ("v1.31.9-eks-1234", UNKNOWN), ("strange", UNKNOWN)]
    + [("v1.31.9", RED), ("v1.25.1+rke2r1", RED)],
)
def test_versions(version, level):
    found = snapshot().model_copy(update={"version": version, "provider": ""})
    found.provider = health._provider(version, [])
    assert rate("support", found).level is level


def test_support_depends_on_the_day():
    state = service.State("c", NOW, snapshot())
    for day, level in (("2027-01-10", GREEN), ("2027-08-01", YELLOW), ("2027-11-01", RED)):
        now = dt.datetime.fromisoformat(f"{day}T12:00:00+00:00")
        limits = Thresholds(data_hours=1e6)
        ratings = {r.rule: r for r in evaluate(state, limits, now)}
        assert ratings["support"].level is level, day


def test_who_provides_the_cluster():
    azure = [node(labels={"kubernetes.azure.com/cluster": "x"})]
    assert snapshot(nodes=azure).provider == "AKS"
    assert health._provider("v1.33.4-gke.100", []) == "GKE"
    assert snapshot().provider == ""


@pytest.mark.parametrize(
    ("kind", "level"),
    [("unreachable", RED), ("timeout", RED), ("unauthorized", UNKNOWN), ("untrusted", UNKNOWN)]
    + [("login", UNKNOWN), ("other", UNKNOWN), ("certificate", UNKNOWN), ("forbidden", UNKNOWN)],
)
def test_a_cluster_without_an_answer_is_never_green(kind, level):
    state = service.State("c", NOW, broken(kind))
    ratings = {rating.rule: rating.level for rating in evaluate(state, Thresholds(), NOW)}
    assert ratings.pop("reachable") is level
    assert set(ratings.values()) == {UNKNOWN}
    assert {r.level for r in evaluate(None, Thresholds(), NOW)} == {UNKNOWN}


def test_an_expired_certificate_is_a_problem_of_the_cluster():
    found = broken("certificate", "x509: certificate has expired or is not yet valid")
    assert rate("reachable", found).level is RED


def test_good_news_expires_and_doubts_are_named():
    old = NOW - dt.timedelta(hours=30)
    assert rate("nodes", snapshot(), old).level is UNKNOWN
    assert rate("nodes", snapshot(nodes=[node(ready="False")]), old).level is RED
    far = Identity("id", "v1.37.4", "v1.30.0")
    found = health.collect(Kubectl(), far, Context("c", "https://x", insecure=True))
    rating = rate("reachable", found)
    assert rating.level is UNKNOWN and len(rating.reasons) == 2


def test_every_rule_is_covered():
    assert set(RULES) == {*CASES, "support", "cves"}


def test_vulnerabilities_in_images_are_rated_even_while_the_cluster_is_silent():
    from hlidskjalf_core.cve.models import Finding, Gap, Report

    def rated(report, **found):
        state = service.State("c", NOW, ClusterSnapshot(**found))
        (rating,) = [r for r in evaluate(state, Thresholds(), NOW, report) if r.rule == "cves"]
        return rating.level, [str(reason.text) for reason in rating.reasons]

    def finding(severity, **more):
        return Finding(id="CVE-1", package="musl", installed="1", severity=severity, **more)

    assert rated(None) == (UNKNOWN, ["Vulnerabilities were not checked yet."])
    assert rated(Report(database_at=NOW)) == (GREEN, ["No urgent CVEs."])
    assert rated(Report(findings=[finding("HIGH", fixed="2")], database_at=NOW))[0] is YELLOW
    level, texts = rated(
        Report(findings=[finding("CRITICAL", fixed="2")]), probe_mode="unreachable"
    )
    assert level is RED and texts == ["Critical CVEs with an available fix: 1."]
    gap = Gap("The image {image} was not examined yet.", image="x")
    assert rated(Report(gaps=[gap], database_at=NOW)) == (
        UNKNOWN,
        ["Points that could not be checked: 1."],
    )


# --- what is kept ---------------------------------------------------------------------


def test_names_and_reasons_reach_the_user():
    found = snapshot(
        deployments=[workload(available=0)],
        pods=[pod(waiting("ErrImagePull"))],
        argo=[argo("OutOfSync", conditions=[{"message": "first\nsecond"}])],
    )
    texts = [str(r.text) for rule in ("workloads", "pods", "gitops") for r in _reasons(rule, found)]
    assert texts == [
        "Applications without a running pod: 1 (a/web 0/2)",
        "Pods whose image cannot be loaded: 1 (a/p: app:1)",
        "Different from Git in ArgoCD: 1 (a/app: first)",
    ]


def _reasons(rule, found):
    return rate(rule, found).reasons


def test_a_missing_right_names_what_is_missing():
    found = snapshot(pods="forbidden", argo="forbidden")
    entries = [(e.area, str(e.text)) for e in unknown(evaluate(_state(found), Thresholds(), NOW))]
    assert ("pods", "pods could not be read: not possible: pods") in entries
    assert any(area == "gitops" and "applications.argoproj.io" in text for area, text in entries)


def _state(found):
    return service.State("c", NOW, found)


def test_thousands_of_problems_are_counted_but_not_kept():
    found = snapshot(pods=[pod(waiting("ErrImagePull"))] * (KEPT + 7))
    assert len(found.pod_problems) == KEPT and found.pods == KEPT + 7
    texts = [str(reason.text) for reason in _reasons("pods", found)]
    assert "More problems that are not listed: 7" in texts


def test_of_a_repeated_job_only_the_latest_run_counts():
    failed, done = job("Failed", "a", "cron", days=2), job("Complete", "b", "cron", days=1)
    running = job(None, "c", "cron", minutes=1)
    assert snapshot(jobs=[failed, done, running]).pod_problems == []
    later = job("Failed", "d", "cron", hours=1)
    assert [p.name for p in snapshot(jobs=[later, failed, done, running]).pod_problems] == ["a/d"]


def test_new_pods_get_time_to_start():
    fresh = pod(waiting("ContainerCreating"), phase="Pending", ready="False")
    for entry in fresh["status"]["conditions"]:
        entry["lastTransitionTime"] = ago(minutes=2)
    assert rate("pods", snapshot(pods=[fresh])).level is GREEN


def test_an_answer_with_another_shape_is_not_good_news(workspace, tmp_path, monkeypatch):
    kubectl = Kubectl(pods=[{"metadata": {}}])
    monkeypatch.setattr(connection, "open_cluster", lambda *_: (kubectl, FOUND))
    monkeypatch.setattr(clusters, "context_of", lambda *_: ENTRY)
    cluster = Cluster(name="c", kubeconfig="k", context="ctx", id="id")
    found = service.ask(workspace, cluster, Trust(tmp_path / "t"))
    assert (found.reachable, found.error_kind) == (False, "answer")


def test_only_what_the_role_allows_is_read(tmp_path):
    file = tmp_path / "role.yaml"
    file.write_text(connection.role())
    allowed = {
        f"{name}.{group}" if group else name
        for rule in YamlFile(file).data["rules"]
        for group in rule["apiGroups"]
        for name in rule["resources"]
    }
    assert {*health.QUERIES, *health.OPTIONAL} <= allowed
    assert set(health.QUERIES) <= set(connection.NEEDED)


# --- asking and keeping ----------------------------------------------------------------


@pytest.fixture
def listed(workspace, tmp_path):
    path = tmp_path / "kubeconfig"
    path.write_text("{}")
    entries = [
        Cluster(name=name, kubeconfig=str(path), context="ctx", id=name) for name in ("a", "b")
    ]
    for entry in entries:
        clusters.add(workspace, entry)
    return entries


def test_answers_are_saved_and_belong_to_one_cluster(
    workspace, registry, listed, tmp_path, monkeypatch
):
    monkeypatch.setattr(service, "ask", lambda _w, cluster, *_: ClusterSnapshot(id=cluster.id))
    arrived = []
    with registry.database(workspace) as database:
        trust = Trust(tmp_path / "t")
        service.refresh(workspace, database, trust, arrived.append)
        assert {state.name for state in arrived} == {"a", "b"}
        assert set(service.states(database, listed)) == {"a", "b"}
        other = listed[0].model_copy(update={"id": "new"})
        assert service.states(database, [other]) == {}, "the name belongs to another one now"


def test_a_rejected_login_is_only_repeated_on_request(
    workspace, registry, listed, tmp_path, monkeypatch
):
    asked = []

    def ask(_workspace, cluster, *_):
        asked.append(cluster.name)
        found = broken("unauthorized" if cluster.name == "a" else "timeout")
        found.id = cluster.id
        return found

    monkeypatch.setattr(service, "ask", ask)

    def refresh(**options):
        asked.clear()
        with registry.database(workspace) as database:
            trust = Trust(tmp_path / "t")
            service.refresh(workspace, database, trust, lambda _: None, **options)
        return sorted(asked)

    assert refresh(automatic=True) == ["a", "b"]
    assert refresh(automatic=True) == ["b"]
    assert refresh() == ["a", "b"]
    later = (NOW + dt.timedelta(minutes=5)).timestamp()
    os.utime(listed[0].kubeconfig, (later, later))
    assert refresh(automatic=True) == ["a", "b"], "somebody has logged in again"


def test_a_cancelled_round_leaves_no_answer(workspace, registry, listed, tmp_path, monkeypatch):
    def ask(*_):
        raise Cancelled

    monkeypatch.setattr(service, "ask", ask)
    with registry.database(workspace) as database:
        trust = Trust(tmp_path / "t")
        service.refresh(workspace, database, trust, pytest.fail, cancel=threading.Event())
        assert service.states(database, listed) == {}


# --- recorded answers ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        # One node switched off and one cordoned, with applications that are broken on purpose.
        (
            "three-nodes",
            {"nodes": RED, "workloads": RED, "pods": RED, "volumes": YELLOW}
            | {"certificates": YELLOW, "gitops": YELLOW, "support": GREEN},
        ),
        (
            "one-node",
            {"nodes": GREEN, "volumes": NOTHING, "certificates": GREEN}
            | {"gitops": RED, "support": GREEN},
        ),
    ],
)
def test_recorded_clusters(name, expected):
    recording = json.loads((Path(__file__).parent / f"clusters/{name}.json").read_text())
    at = dt.datetime.fromisoformat(recording["recorded_at"])
    kubectl = Kubectl(**recording["answers"])
    state = service.State("c", at, health.collect(kubectl, FOUND, ENTRY))
    ratings = {rating.rule: rating.level for rating in evaluate(state, Thresholds(), at)}
    assert {rule: ratings[rule] for rule in expected} == expected
    assert state.snapshot.missing == {}


# --- images -----------------------------------------------------------------------------


def running(name, node="n1", phase="Running", owner=None, hash_="", spec=None, **statuses):
    meta = {"name": name, "namespace": "shop"}
    if owner:
        meta["ownerReferences"] = [{"kind": owner[0], "name": owner[1]}]
    if hash_:
        meta["labels"] = {"pod-template-hash": hash_}
    spec = {"nodeName": node, **(spec or {})}
    return {"metadata": meta, "spec": spec, "status": {"phase": phase, **statuses}}


def started(image, image_id):
    return {"image": image, "imageID": image_id}


def test_images_are_grouped_by_digest_and_architecture():
    from hlidskjalf_core.cluster.models import Node

    nodes = [
        Node(name="n1", architecture="amd64", os="linux"),
        Node(name="n2", architecture="arm64"),
    ]
    web = started("web:1", "docker.io/r/web@sha256:1")
    pods = [
        running("web-5d9-a", owner=("ReplicaSet", "web-5d9"), hash_="5d9", containerStatuses=[web]),
        running("web-5d9-b", node="n2", owner=("ReplicaSet", "web-5d9"), hash_="5d9",
                containerStatuses=[web]),
        running("db-0", owner=("StatefulSet", "db"),
                initContainerStatuses=[started("init:1", "docker-pullable://r/init@sha256:2")],
                containerStatuses=[web, started("own:1", "sha256:3")]),
        running("new", phase="Pending", containerStatuses=[started("new:1", "")]),
        running("gone", node="n9", containerStatuses=[started("x:1", "r/x@sha256:4")]),
        running("done", phase="Succeeded", containerStatuses=[started("old:1", "r/o@sha256:5")]),
        running("named", containerStatuses=[{"name": "c", **started("sha256:6", "r/n@sha256:6")}],
                spec={"containers": [{"name": "c", "image": "named:1"}]}),
    ]  # fmt: skip
    found = {(i.name, i.platform): i for i in health.images(pods, nodes)}
    assert set(found) == {
        ("web:1", "linux/amd64"), ("web:1", "linux/arm64"), ("init:1", "linux/amd64"),
        ("own:1", "linux/amd64"), ("new:1", "linux/amd64"), ("x:1", ""), ("named:1", "linux/amd64"),
    }  # fmt: skip
    assert found["web:1", "linux/amd64"].apps == ["shop/db", "shop/web"]
    assert found["web:1", "linux/arm64"].digest == "docker.io/r/web@sha256:1"
    assert found["init:1", "linux/amd64"].digest == "r/init@sha256:2"
    assert [found[key].problem for key in (("own:1", "linux/amd64"), ("new:1", "linux/amd64"))] == [
        "local",
        "missing",
    ]
    assert found["x:1", ""].problem == "node"


def test_many_applications_of_one_image_are_counted():
    from hlidskjalf_core.cluster.models import Node

    web = started("web:1", "r/web@sha256:1")
    pods = [running(f"p{n:02}", containerStatuses=[web]) for n in range(25)]
    (image,) = health.images(pods, [Node(name="n1", architecture="amd64")])
    assert len(image.apps) == health.APPS_PER_IMAGE and image.more == 5


def test_node_addresses_by_kind():
    item = node()
    item["status"]["addresses"] = [
        {"type": "Hostname", "address": "n1"},
        {"type": "ExternalIP", "address": "203.0.113.5"},
        {"type": "InternalIP", "address": "10.0.0.5"},
        {"type": "InternalIP", "address": "fd00::5"},
    ]
    found = health._node(item)
    assert (found.internal, found.external) == ("10.0.0.5", "203.0.113.5")
    assert found.addresses == ["10.0.0.5", "203.0.113.5", "fd00::5", "n1"]
