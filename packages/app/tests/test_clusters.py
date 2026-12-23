# SPDX-License-Identifier: GPL-3.0-only
import datetime as dt
import threading

import pytest
from helpers import Store, idle, until
from hlidskjalf import clusters as views
from hlidskjalf import window as windows
from hlidskjalf.clusters import AddClusterDialog, AllowDialog, ClusterView
from hlidskjalf.window import MainWindow
from hlidskjalf_core.cluster import clusters, connection, kubeconfig, service
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.cluster.models import App, Certificate, ClusterSnapshot, Node, Owner
from hlidskjalf_core.cluster.service import State
from hlidskjalf_core.cve.models import Gap
from hlidskjalf_core.errors import ClusterError
from hlidskjalf_core.rating.rules import Rating
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.text import Text

PLAIN = Context("ctx", "https://10.0.0.1:6443")
LOGIN = Context("login", "https://10.0.0.2:6443", ("aws", "eks"), ("TOKEN=geheim",))


def cluster(name="prod", number="1"):
    return Cluster(name=name, kubeconfig="~/.kube/config", context="ctx", id=number)


def state(name="prod", number="1", minutes=0, **more):
    at = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=minutes)
    nodes = [Node(name="n1", ready=True, control_plane=True, version="v1.37.4")]
    found = {"id": number, "version": "v1.37.4", "nodes": nodes, "pods": 3, "workloads": 2}
    ends = at + dt.timedelta(days=99)
    found |= {"claims": 1, "certificates": [Certificate(name="API", not_after=ends)]}
    found |= {"owners": {"a/web": Owner(tool="Helm", name="a/web")}} | more
    return State(name, at, ClusterSnapshot(**found))


def silent(kind, text="broken", **more):
    return state(probe_mode="unreachable", error_kind=kind, error=Text(text), **more)


@pytest.fixture
def window(app, tmp_path):
    window = MainWindow(Registry(tmp_path / "data"), Store())
    window.create_workspace(tmp_path / "ws", "Beispiel", production=False)
    until(app, lambda: idle(window))
    yield window
    window.close()


@pytest.fixture
def reachable(monkeypatch):
    """Clusters that answer without a kubectl."""
    asked = []

    def ask(_workspace, entry, trust, _cancel=None, _gitlab=None):
        asked.append(entry.name)
        context = Context("ctx", "https://x", ("aws",)) if entry.name == "login" else PLAIN
        if not trust.allows(context):
            return silent("untrusted", number=entry.id).snapshot
        return state(entry.name, entry.id).snapshot

    monkeypatch.setattr(service, "ask", ask)
    return asked


# --- the list -------------------------------------------------------------------


def test_list_and_details(app):
    view = ClusterView()
    assert "No clusters yet" in view.summary.text() and not view.remove.isEnabled()
    broken = App(tool="ArgoCD", kind="Application", name="a/shop", state="differs")
    view.show_clusters(
        [cluster(), cluster("test", "2")],
        {"prod": state(tools=["ArgoCD"], app_problems=[broken])},
    )
    assert view.summary.text() == "yellow: 1   unknown: 1"
    # Also unknown: the vulnerabilities in its images.
    assert view.table.item(0, 1).text() == "yellow 1, unknown 2"
    assert view.table.item(1, 2).text() == "not queried yet"
    view.table.selectRow(0)
    rows = [
        (view.reasons.item(row, 0).text(), view.reasons.item(row, 2).text())
        for row in range(view.reasons.rowCount())
    ]
    assert ("GitOps", "Different from Git in ArgoCD: 1 (a/shop)") in rows
    facts = " ".join(view.facts.item(row, 1).text() for row in range(view.facts.rowCount()))
    assert "Control plane, v1.37.4" in facts and "2 with 3 pods" in facts


def test_applications_show_owner_source_and_merge_requests(app):
    from hlidskjalf_core.cluster.models import MergeRequest, Place

    root = Owner(tool="ArgoCD", kind="Application", name="argocd/root")
    git = Place(
        kind="git", repo="https://git.example.org/team/deploy", path="shop", revision="main"
    )
    found = {
        "shop/web": Owner(
            tool="ArgoCD", kind="Application", name="argocd/shop", sources=[git], defined_in=root
        ),
        "kube-system/traefik": Owner(tool="k3s", kind="HelmChart", name="kube-system/traefik"),
        "zwei/x": Owner(
            tool="unclear", doubt=Text("Claimed by several tools: {tools}", tools="ArgoCD, Flux")
        ),
        "plain/y": Owner(),
    }
    request = MergeRequest(
        repo="r", iid=3, title="Update web", author="renovate-bot", apps=["shop/web"]
    )
    view = ClusterView()
    view.show_clusters([cluster()], {"prod": state(owners=found, merge_requests=[request])})
    view.table.selectRow(0)
    assert view.pages.tabText(1) == "Applications"
    rows = {
        view.apps.item(row, 0).text(): [view.apps.item(row, column).text() for column in (1, 2, 3)]
        for row in range(view.apps.rowCount())
    }
    assert rows["shop/web"] == [
        "ArgoCD Application argocd/shop\ndefined by ArgoCD Application argocd/root",
        "https://git.example.org/team/deploy shop @ main",
        "!3 Update web (renovate-bot)",
    ]
    assert rows["kube-system/traefik"][0] == "k3s HelmChart kube-system/traefik"
    assert rows["zwei/x"][0] == "unclear: Claimed by several tools: ArgoCD, Flux"
    assert rows["plain/y"] == ["nobody", "", ""]
    ratings = {rating.rule: rating for rating in view.ratings["prod"]}
    assert ratings["owners"].level is Level.YELLOW


def test_older_answers_do_not_replace_newer_ones(app):
    view = ClusterView()
    view.show_clusters([cluster()], {})
    view.show_state(state(version="v1.37.5"))
    view.show_clusters([cluster()], {"prod": state(minutes=9)})
    assert view.table.item(0, 3).text() == "v1.37.5"
    view.show_state(state(number="other", version="v9"))
    view.show_state(state("gone"))
    assert view.table.item(0, 3).text() == "v1.37.5" and view.table.rowCount() == 1
    view.show_clusters([cluster(number="2")], {})
    assert view.table.item(0, 2).text() == "not queried yet", "another cluster with this name"


def test_nodes_left_cordoned_are_shown(app):
    view = ClusterView()
    assert view.cordoned.isHidden()
    since = dt.datetime(2026, 3, 1, 9, 30, tzinfo=dt.UTC)
    view.show_cordoned([("prod", "n2", since)])
    assert not view.cordoned.isHidden()
    assert "n2 in prod since" in view.cordoned.text() and "kubectl uncordon" in view.cordoned.text()
    view.show_cordoned([])
    assert view.cordoned.isHidden()


def test_a_vulnerability_in_two_packages_is_named_once(app):
    from hlidskjalf.merges import plan_text
    from hlidskjalf_core.cluster.models import Place
    from hlidskjalf_core.gitops.models import ImagePlan, Vulnerability

    fixed = [Vulnerability(id="CVE-1", package=p) for p in ("a", "b")] + [
        Vulnerability(id="CVE-2", package="a")
    ]
    plan = ImagePlan(
        id="1",
        cluster="prod",
        cluster_id="1",
        created_at=dt.datetime.now(dt.UTC),
        app="web/shop",
        owner=Owner(tool="ArgoCD"),
        place=Place(kind="git"),
        image="x:1",
        target="x:2",
        repo="git.example.org/group/project",
        fixed=fixed,
        compared=True,
    )
    lines = plan_text(plan).splitlines()
    assert "Fixed: 3. Remaining: 0. New: 0." in lines and "CVE-1, CVE-2" in lines


def test_names_from_a_cluster_are_not_html(app):
    view = ClusterView()
    view.show_clusters([cluster()], {"prod": silent("timeout", "<b>x</b>")})
    assert view.table.item(0, 2).text() == "<b>x</b>"
    assert "<b>" not in view.table.item(0, 1).toolTip()


def test_only_an_unknown_login_program_can_be_allowed(app):
    view = ClusterView()
    view.show()
    asked = []
    view.allow_requested.connect(asked.append)
    view.show_clusters([cluster()], {"prod": silent("unauthorized")})
    assert not view.allow.isVisible()
    view.show_state(silent("untrusted"))
    assert view.allow.isVisible()
    view.allow.click()
    assert asked == [cluster()]
    view.hide()


def test_the_role_can_be_copied(app):
    view = ClusterView()
    view.role.click()
    assert app.clipboard().text() == connection.role()


# --- the dialogs ----------------------------------------------------------------


def test_adding_needs_a_context_and_a_free_name(app):
    dialog = AddClusterDialog({"prod"})
    asked = []
    dialog.path_changed.connect(asked.append)
    dialog.start("")
    assert asked == [] and not dialog.ok.isEnabled()
    dialog.start("/tmp/kc")
    dialog.show_contexts("/tmp/old", [PLAIN])
    assert dialog.contexts.count() == 0, "an answer about another file"
    dialog.show_contexts("/tmp/kc", [PLAIN, LOGIN])
    assert asked == ["/tmp/kc"] and dialog.name.text() == "ctx"
    assert dialog.server.text() == PLAIN.server and dialog.ok.isEnabled()
    dialog.name.setText("prod")
    assert not dialog.ok.isEnabled() and "already" in dialog.problem.text()
    dialog.name.setText(" ")
    assert not dialog.ok.isEnabled()
    dialog.name.setText("neu")
    assert dialog.ok.isEnabled()
    dialog.file.setText("/tmp/other")
    assert not dialog.ok.isEnabled(), "the contexts belong to the file before"
    dialog.show_contexts("/tmp/kc", ClusterError("{path} does not exist.", path="x"))
    assert "x does not exist." in dialog.problem.text() and dialog.context() is None


def test_a_login_program_is_shown_and_needs_consent(app):
    dialog = AddClusterDialog(set())
    dialog.start("/tmp/kc")
    dialog.show_contexts("/tmp/kc", [LOGIN, PLAIN])
    assert "aws eks" in dialog.program.text() and "geheim" not in dialog.program.text()
    assert not dialog.ok.isEnabled()
    dialog.allowed.setChecked(True)
    assert dialog.ok.isEnabled()
    dialog.contexts.setCurrentIndex(1)
    dialog.contexts.setCurrentIndex(0)
    assert not dialog.allowed.isChecked() and not dialog.ok.isEnabled()
    assert "aws eks" in AllowDialog("prod", LOGIN).program.text()


def test_paths_below_the_own_folder_fit_for_others(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert views._shortened(str(tmp_path / ".kube/config")) == "~/.kube/config"
    assert views._shortened("/etc/kc") == "/etc/kc"
    assert views.default_kubeconfig() == ""


# --- in the window --------------------------------------------------------------


def test_from_adding_to_removing(app, window, reachable, monkeypatch):
    def add(workspace, name, path, context, trust, **_):
        clusters.add(workspace, Cluster(name=name, kubeconfig=path, context=context, id="7"))
        return connection.Connection("7", "v1", "v1", ("pods",), (Gap("pods are missing"),))

    monkeypatch.setattr(connection, "add", add)
    messages = []
    monkeypatch.setattr(window, "show_message", lambda *texts, **_: messages.append(texts))
    assert not window.page.refresh.isEnabled() and not window.page.check.isEnabled()
    window.add_cluster("prod", "/tmp/kc", PLAIN)
    view = window.page.clusters
    until(app, lambda: view.states and idle(window))
    assert reachable == ["prod"] and "pods are missing" in messages[0][2]
    assert view.table.item(0, 2).text() == "reachable" and window.page.refresh.isEnabled()
    assert window.page.check.isEnabled(), "images can be checked without any server"
    until(app, lambda: not window.page.tabs.tabIcon(1).isNull())
    window.refresh()
    until(app, lambda: len(reachable) == 2 and idle(window))
    window.remove_cluster("prod")
    until(app, lambda: not view.clusters and idle(window))
    assert clusters.load(window.workspace) == [] and view.ratings == {}


def test_answers_are_there_after_opening_again(app, window, reachable):
    clusters.add(window.workspace, cluster())
    window.refresh()
    until(app, lambda: reachable and idle(window))
    root = window.workspace.root
    window.close_workspace()
    reachable.clear()
    window.open_workspace(root)
    until(app, lambda: window.page.clusters.states and idle(window))
    assert window.page.clusters.ratings["prod"]
    found = window.page.unchecked.table
    until(app, lambda: any(found.item(r, 0).text() == "prod" for r in range(found.rowCount())))


def test_allowing_a_program_asks_the_cluster_again(app, window, reachable, monkeypatch):
    clusters.add(window.workspace, cluster("login"))
    window.reload()
    window.refresh()
    view = window.page.clusters
    until(app, lambda: view.states and idle(window))
    assert view.states["login"].snapshot.error_kind == "untrusted"
    context = Context("ctx", "https://x", ("aws",))
    monkeypatch.setattr(clusters, "context_of", lambda *_: context)
    monkeypatch.setattr(windows.AllowDialog, "exec", lambda self: True)
    window._ask_allow(view.clusters[0])
    until(app, lambda: view.states["login"].snapshot.reachable and idle(window))
    assert not (window.workspace.root / "programs.json").exists()


def test_the_dialog_gets_the_contexts_of_the_chosen_file(app, window, monkeypatch):
    monkeypatch.setattr(windows, "default_kubeconfig", lambda: "/tmp/kc")
    read = []

    def contexts(path):
        read.append(str(path))
        if len(read) > 1:
            raise ClusterError("broken")
        return [PLAIN]

    monkeypatch.setattr(kubeconfig, "contexts", contexts)
    added = []
    monkeypatch.setattr(window, "add_cluster", lambda *found: added.append(found))

    def run(dialog):
        until(app, lambda: dialog.ok.isEnabled())
        return True

    monkeypatch.setattr(windows.AddClusterDialog, "exec", run)
    window.page.clusters.add.click()
    assert added == [("ctx", "/tmp/kc", PLAIN)] and read == ["/tmp/kc"]

    def fails(dialog):
        until(app, lambda: "broken" in dialog.problem.text())
        return False

    monkeypatch.setattr(windows.AddClusterDialog, "exec", fails)
    window.page.clusters.add.click()
    assert len(added) == 1


def test_a_broken_list_is_reported_and_servers_go_on(app, window):
    file = window.workspace.root / "clusters.yaml"
    file.write_text("version: 1\nclusters: [{name: a, passwort: x}]\n")
    window.reload()
    view = window.page.clusters
    until(app, lambda: "invalid" in view.problem.text() and idle(window))
    window.refresh()
    until(app, lambda: idle(window))
    assert not window.page.refresh_problem.text()
    file.unlink()
    window.reload()
    until(app, lambda: not view.problem.text())


def test_answers_of_a_closed_workspace_are_dropped(app, window, monkeypatch):
    clusters.add(window.workspace, cluster())
    window.reload()
    until(app, lambda: window.page.clusters.clusters and idle(window))
    going, end = threading.Event(), threading.Event()

    def ask(*_):
        going.set()
        end.wait(10)
        return state().snapshot

    monkeypatch.setattr(service, "ask", ask)
    window.refresh()
    until(app, going.is_set)
    window.close_workspace()
    end.set()
    until(app, lambda: idle(window))
    assert window.page.clusters.states == {}


def test_the_tab_shows_the_worst_level():
    ratings = [[Rating("a", Level.GREEN)], [Rating("a", Level.UNKNOWN), Rating("b", Level.GREEN)]]
    assert views.overall_of(ratings) is Level.UNKNOWN
    assert views.overall_of([]) is None


def test_vulnerabilities_of_the_images_are_rated(app):
    from hlidskjalf_core.cluster.models import Image
    from hlidskjalf_core.cve.models import Finding, Report

    view = ClusterView()
    images = [Image(name="web:1", digest="r@sha256:1"), Image(name="own:1", problem="local")]
    found = Finding(id="CVE-1", package="musl", installed="1", severity="CRITICAL", fixed="2")
    view.show_clusters([cluster()], {"prod": state(images=images)}, {"prod": Report(about="1")})
    view.show_report("prod", Report(findings=[found], about="1"))
    view.show_report("prod", Report(about="another cluster"))
    ratings = {rating.rule: rating.level for rating in view.ratings["prod"]}
    assert ratings["cves"] is Level.RED
    view.table.selectRow(0)
    rows = range(view.facts.rowCount())
    facts = {view.facts.item(r, 0).text(): view.facts.item(r, 1).text() for r in rows}
    assert facts["Images"] == "2 by architecture, not examinable: 1"
    view.show_clusters([cluster(number="2")], {})
    assert view.reports == {}, "the report belongs to the cluster that had the name before"


def test_an_image_is_updated_by_merge_request_from_the_window(app, window, tmp_path, monkeypatch):
    import datetime as dt
    import sys
    from pathlib import Path

    # The GitLab of the core tests, on top of a real Git repository.
    sys.path.insert(0, str(Path(__file__).parents[2] / "core" / "tests"))
    from gitlab import GitLab
    from hlidskjalf_core import credentials
    from hlidskjalf_core.cluster import clusters as listed
    from hlidskjalf_core.cluster.models import Image, Place
    from hlidskjalf_core.cve.models import Finding, Report
    from hlidskjalf_core.gitops import plan as merge_plans

    old, new = "ghcr.io/team/shop:1.0", "ghcr.io/team/shop:1.1"
    lab = GitLab(tmp_path / "git", {"shop/d.yaml": f"spec:\n  image: {old}\n"})
    try:
        host = lab.url.removeprefix("http://")
        git = Place(kind="git", repo=f"{lab.url}/group/project.git", path="shop", revision="main")
        owner = Owner(tool="ArgoCD", kind="Application", name="argocd/shop", sources=[git])
        image = Image(
            name=old, digest="ghcr.io/team/shop@sha256:1", platform="linux/amd64", apps=["web/shop"]
        )
        current = window.workspace
        listed.add(current, Cluster(name="prod", kubeconfig="/kc", context="ctx", id="1"))
        found = state(owners={"web/shop": owner}, images=[image])
        with window.registry.database(current) as database:
            database.add_snapshot(
                "prod", service.CLUSTER, found.collected_at, found.snapshot.model_dump(mode="json")
            )
            stale = Finding(
                id="CVE-1", package="openssl", installed="1", severity="HIGH", image=old
            )
            data = Report(findings=[stale]).model_dump(mode="json")
            database.replace_snapshot("prod", "cluster_cves", dt.datetime.now(dt.UTC), data)
        window.save_credential(
            credentials.gitlab_entry(host), credentials.gitlab_value("token", lab.url)
        )
        monkeypatch.setattr(merge_plans, "examiner", lambda *_: lambda image, platform: Report())
        until(app, lambda: idle(window))
        window._refresh_clusters()
        until(app, lambda: "prod" in window.page.clusters.states and idle(window))
        dialog = window.ask_merge("prod", "web/shop")
        assert dialog.image.currentData() == old and not dialog.approve.isEnabled()
        dialog.tag.setText("1.1")
        dialog.make.click()
        until(app, lambda: dialog.plan is not None and idle(window))
        assert dialog.approve.isEnabled(), dialog.summary.text()
        assert (
            f"+  image: {new}" in dialog.diff.toPlainText() and "Fixed: 1." in dialog.summary.text()
        )
        dialog.approve.click()
        until(app, lambda: "Merge request !1 is open" in dialog.summary.text() and idle(window))
        assert lab.read("shop/d.yaml", "hlidskjalf/web-shop-1.1") == f"spec:\n  image: {new}\n"
        assert lab.read("shop/d.yaml") == f"spec:\n  image: {old}\n", "nothing merged"
        view = window.page.clusters
        until(app, lambda: view.merge_records)
        view.table.selectRow(0)
        assert view.merges.item(0, 2).text() == "!1"
        assert view.merges.item(0, 3).text() == "open, waiting for the merge"
        dialog.close()
    finally:
        lab.close()


def test_a_plain_workload_is_updated_directly_and_a_broken_image_stops(app, window, monkeypatch):
    import sys
    from pathlib import Path

    # The cluster of the core tests that answers like kubectl.
    sys.path.insert(0, str(Path(__file__).parents[2] / "core" / "tests"))
    from hlidskjalf_core.cluster import clusters as listed
    from hlidskjalf_core.cluster.models import Image
    from hlidskjalf_core.cve.models import Report
    from hlidskjalf_core.direct import plan as direct_plans
    from hlidskjalf_core.direct import run as direct_run
    from hlidskjalf_core.gitops import plan as merge_plans
    from test_direct import NEW, OLD, FakeCluster

    fake = FakeCluster()
    monkeypatch.setattr(direct_plans, "writer_for", fake.writer)
    monkeypatch.setattr(direct_run, "POLL", 0.01)
    monkeypatch.setattr(merge_plans, "examiner", lambda *_: lambda image, platform: Report())
    image = Image(name=OLD, digest="ghcr.io/team/shop@sha256:1", apps=["web/shop"])
    current = window.workspace
    listed.add(current, Cluster(name="prod", kubeconfig="/kc", context="ctx", id="1"))
    found = state(owners={"web/shop": Owner()}, images=[image])
    with window.registry.database(current) as database:
        database.add_snapshot(
            "prod", service.CLUSTER, found.collected_at, found.snapshot.model_dump(mode="json")
        )
    until(app, lambda: idle(window))
    window._refresh_clusters()
    until(app, lambda: "prod" in window.page.clusters.states and idle(window))
    view = window.page.clusters
    view.table.selectRow(0)
    assert not view.helm.isChecked()
    view.helm.click()
    until(app, lambda: listed.load(current)[0].helm and idle(window))

    fake.outcome = "ImagePullBackOff"
    dialog = window.ask_merge("prod", "web/shop")
    assert dialog.way == "kubectl" and not dialog.source.isVisible()
    dialog.tag.setText("1.1")
    dialog.make.click()
    until(app, lambda: dialog.plan is not None and idle(window))
    assert f"+        image: {NEW}" in dialog.diff.toPlainText()
    assert "Rolls out: Deployment web/shop" in dialog.summary.text()
    assert dialog.approve.isEnabled(), dialog.summary.text()
    dialog.approve.click()
    until(app, lambda: dialog.summary.text().startswith("Failed:"), 20)
    assert "ImagePullBackOff. The old version keeps running" in dialog.summary.text()
    until(app, lambda: view.merge_records and idle(window))
    assert view.merges.item(0, 2).text() == "kubectl"
    assert view.merges.item(0, 3).text().startswith("failed: shop-b: ImagePullBackOff")
    dialog.close()


# --- nodes as servers -----------------------------------------------------------


def test_nodes_become_servers(app, tmp_path):
    from hlidskjalf.clusters import NodeServersDialog
    from hlidskjalf_core.inventory import Host

    key = tmp_path / "id_node"
    nodes = [
        Node(name="cp1", control_plane=True, internal="10.0.0.1", addresses=["10.0.0.1", "cp1"]),
        Node(name="w1", internal="10.0.0.2", external="203.0.113.2", addresses=["10.0.0.2", "w1"]),
        Node(name="w2", internal="10.0.0.3", addresses=["10.0.0.3"]),
        Node(name="win1", os="windows", internal="10.0.0.4"),
    ]
    dialog = NodeServersDialog("prod-eu", nodes, [Host("old", address="10.0.0.3")])
    notes = [dialog.table.item(row, 2).text() for row in range(4)]
    assert notes == ["control plane", "", "already the server old", "Not a Linux node (windows)."]
    assert dialog.addresses[1].currentText() == "10.0.0.2"
    dialog.addresses[1].setCurrentText("203.0.113.2")
    dialog.user.setText("ops")
    dialog.key.path.setText(str(key))
    assert dialog.groups.text() == "prod_eu"
    assert dialog.hosts() == [
        Host("cp1", "10.0.0.1", "ops", groups=("prod_eu",), key=str(key)),
        Host("w1", "203.0.113.2", "ops", groups=("prod_eu",), key=str(key)),
    ]
    for row in (0, 1):
        dialog.table.item(row, 0).setCheckState(views.Qt.CheckState.Unchecked)
    assert not dialog.ok.isEnabled()


def test_button_only_with_nodes(app):
    view = ClusterView()
    view.show_clusters([cluster(), cluster("leer", "2")], {"prod": state()})
    view.table.selectRow(0)
    assert view.nodes.isEnabled()
    asked = []
    view.nodes_requested.connect(asked.append)
    view.nodes.click()
    assert asked == ["prod"]
    view.table.selectRow(1)
    assert not view.nodes.isEnabled()


def test_window_adds_the_nodes(app, window, monkeypatch):
    from hlidskjalf.clusters import NodeServersDialog

    window.page.clusters.show_clusters([cluster()], {"prod": state()})
    monkeypatch.setattr(NodeServersDialog, "exec", lambda self: True)
    window._ask_nodes("prod")
    until(app, lambda: [host.name for host in window.page.hosts] == ["n1"])
    assert window.page.hosts[0].groups == ("prod",)
