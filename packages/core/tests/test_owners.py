# SPDX-License-Identifier: Apache-2.0
"""Who manages an application, and which open merge requests belong to it."""

from __future__ import annotations

import pytest
from gitlab import GitLab
from hlidskjalf_core import credentials, gitlab
from hlidskjalf_core.cluster import health, merge_requests, owners
from hlidskjalf_core.cluster.models import ClusterSnapshot, MergeRequest, Owner, Place
from hlidskjalf_core.cluster.owners import Inventory, normalized, owner
from hlidskjalf_core.errors import GitLabError
from test_cluster_health import api_certificate, meta, pod, snapshot, workload

# Imported for its effect: no test here may reach for a real API server.
assert api_certificate

TRACKING = "argocd.argoproj.io/tracking-id"
REPO = "https://git.example.org/team/deploy.git"


def item(name="web", namespace="shop", labels=None, notes=None):
    found = {"name": name, "namespace": namespace, "labels": labels or {}}
    return {"metadata": found | {"annotations": notes or {}}}


def application(name, namespace="argocd", tracked=None, **source):
    found = item(name, namespace, notes={TRACKING: tracked} if tracked else None)
    return found | {"spec": {"source": source}}


def inventory(argo=(), kustomizations=(), releases=(), sources=None, charts=()):
    return Inventory(list(argo), list(kustomizations), list(releases), sources or {}, list(charts))


def tracked(app):
    return item(notes={TRACKING: f"{app}:apps/Deployment:shop/web"})


def flux_label(kind, name, namespace="flux-system"):
    group = f"{kind}.toolkit.fluxcd.io"
    return {f"{group}/name": name, f"{group}/namespace": namespace}


# --- owners ---------------------------------------------------------------------


def test_argocd_names_the_source_and_the_app_of_apps():
    apps = [
        application(
            "shop",
            tracked="argocd_root:argoproj.io/Application:argocd/shop",
            repoURL=REPO,
            path="shop",
            targetRevision="main",
        ),
        application("root", repoURL=REPO, path="apps", targetRevision="HEAD"),
    ]
    found = owner(tracked("argocd_shop"), inventory(apps))
    assert (found.tool, found.kind, found.name) == ("ArgoCD", "Application", "argocd/shop")
    assert found.sources == [Place(kind="git", repo=REPO, path="shop", revision="main")]
    assert found.defined_in.name == "argocd/root" and found.defined_in.defined_in is None


def test_older_argocd_tracks_by_label():
    apps = [application("shop", repoURL=REPO, path=".")]
    found = owner(item(labels={"app.kubernetes.io/instance": "shop"}), inventory(apps))
    assert found.tool == "ArgoCD" and found.name == "argocd/shop"
    # The same label is common without ArgoCD.
    assert owner(item(labels={"app.kubernetes.io/instance": "x"}), inventory(apps)).tool == ""


def test_an_application_of_argocd_must_exist_once():
    def doubt(found):
        return found.tool, found.doubt.template

    apps = [application("shop", "team-a"), application("shop", "team-b")]
    assert doubt(owner(tracked("gone"), inventory(apps)))[1].endswith("which does not exist.")
    found = owner(item(labels={"app.kubernetes.io/instance": "shop"}), inventory(apps))
    assert doubt(found) == (
        "unclear",
        "ArgoCD names the application {name}, which exists several times.",
    )
    assert owner(tracked("team-b_shop"), inventory(apps)).name == "team-b/shop"
    # Without the right to read applications, only the name is known.
    unread = owner(tracked("team-b_shop"), Inventory(None, [], [], {}))
    assert (unread.tool, unread.name, unread.sources) == ("ArgoCD", "team-b/shop", [])


def test_an_app_of_apps_that_points_at_itself_ends():
    apps = [application("loop", tracked="argocd_loop:argoproj.io/Application:argocd/loop")]
    found, depth = owner(tracked("argocd_loop"), inventory(apps)), 0
    while found.defined_in:
        found, depth = found.defined_in, depth + 1
    assert depth == owners.DEPTH


def test_flux_names_repository_path_and_branch():
    sources = {
        "GitRepository": [
            item("repo", "flux-system") | {"spec": {"url": REPO, "ref": {"branch": "prod"}}}
        ],
        "HelmRepository": [item("charts", "flux-system") | {"spec": {"url": "https://charts"}}],
    }
    kustomization = item("shop", "flux-system") | {
        "spec": {"path": "./shop", "sourceRef": {"kind": "GitRepository", "name": "repo"}}
    }
    chart = {
        "chart": "podinfo",
        "version": "6.7.0",
        "sourceRef": {"kind": "HelmRepository", "name": "charts"},
    }
    release = item("pi", "flux-system", labels=flux_label("kustomize", "shop")) | {
        "spec": {"chart": {"spec": chart}}
    }
    found = inventory(kustomizations=[kustomization], releases=[release], sources=sources)
    by_kustomization = owner(item(labels=flux_label("kustomize", "shop")), found)
    assert by_kustomization.sources == [
        Place(kind="git", repo=REPO, path="./shop", revision="prod")
    ]
    by_release = owner(item(labels=flux_label("helm", "pi")), found)
    assert (by_release.kind, by_release.sources[0].chart) == ("HelmRelease", "podinfo")
    assert by_release.defined_in.name == "flux-system/shop"
    missing = owner(item(labels=flux_label("helm", "gone")), found)
    assert missing.tool == "unclear" and "HelmRelease" in missing.doubt.template


def test_helm_and_k3s():
    release = {"meta.helm.sh/release-name": "pi", "meta.helm.sh/release-namespace": "web"}
    labels = {"app.kubernetes.io/managed-by": "Helm", "helm.sh/chart": "podinfo-6.7.0"}
    found = owner(item(labels=labels, notes=release), inventory())
    assert (found.tool, found.name, found.chart) == ("Helm", "web/pi", "podinfo-6.7.0")
    charts = [item("pi", "kube-system") | {"spec": {"targetNamespace": "web"}}]
    assert owner(item(labels=labels, notes=release), inventory(charts=charts)).tool == "k3s"
    k3s = item(
        notes={"objectset.rio.cattle.io/hash": "1", "objectset.rio.cattle.io/owner-name": "dns"}
    )
    assert (owner(k3s, inventory()).tool, owner(k3s, inventory()).name) == ("k3s", "dns")
    template = owner(item(labels=labels), inventory())
    assert template.tool == "unclear" and "not installed as a release" in template.doubt.template
    assert owner(item(), inventory()) == Owner()


def test_two_tools_at_once_are_unclear():
    apps = [application("shop", repoURL=REPO)]
    both = tracked("argocd_shop")
    both["metadata"]["labels"] = flux_label("kustomize", "shop")
    found = owner(both, inventory(apps))
    assert found.tool == "unclear" and str(found.doubt) == "Claimed by several tools: ArgoCD, Flux"
    # A HelmRelease of Flux is a Helm release too. That is no second tool.
    release = {"meta.helm.sh/release-name": "pi"}
    found = inventory(releases=[item("pi", "flux-system") | {"spec": {}}])
    assert owner(item(labels=flux_label("helm", "pi"), notes=release), found).tool == "Flux"


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example.org/team/deploy.git",
        "https://user@git.example.org/team/deploy/",
        "git@git.example.org:team/deploy.git",
        "ssh://git@git.example.org/team/deploy",
        "HTTPS://Git.Example.org/Team/Deploy",
    ],
)
def test_repositories_are_compared_however_they_are_written(url):
    assert normalized(url) == "git.example.org/team/deploy"


def test_applications_are_named_as_the_user_knows_them():
    cron = {"kind": "CronJob", "metadata": meta("nightly"), "spec": {}}
    job = {"metadata": meta("nightly-1", ownerReferences=[{"kind": "CronJob", "name": "nightly"}])}
    of_job = {"ownerReferences": [{"kind": "Job", "name": "nightly-1"}]}
    found = snapshot(
        deployments=[workload()],
        cron=[cron],
        jobs=[job],
        pods=[pod(**of_job), {**pod(), "metadata": meta("lonely")}],
    )
    assert sorted(found.owners) == ["a/lonely", "a/nightly", "a/web"]
    assert {app for image in found.images for app in image.apps} == {"a/lonely", "a/nightly"}


def test_owners_of_many_applications_are_counted():
    many = [workload(name=f"w{number}") for number in range(health.OWNERS_KEPT + 3)]
    found = snapshot(deployments=many)
    assert len(found.owners) == health.OWNERS_KEPT
    assert [str(gap) for gap in found.missing["owners"]] == [
        "More applications whose owner is not kept: 3"
    ]


# --- merge requests -------------------------------------------------------------


def deployment(image):
    return f"kind: Deployment\nspec: {{image: {image}}}\n"


@pytest.fixture
def lab(tmp_path):
    files = {"shop/d.yaml": deployment("shop:1"), "apps/pi.yaml": "chart: podinfo\nversion: 1\n"}
    found = GitLab(tmp_path, files)
    yield found
    found.close()


def sources(url, path, revision="main"):
    return [Place(kind="git", repo=url, path=path, revision=revision)]


def cluster(lab):
    url = f"{lab.url}/group/project.git"
    parent = Owner(tool="ArgoCD", name="argocd/root", sources=sources(url, "apps", "HEAD"))
    chart = [Place(kind="helm", repo="https://charts", chart="podinfo", revision="1")]
    return ClusterSnapshot(
        owners={
            "shop/web": Owner(tool="ArgoCD", sources=sources(url, "./shop/")),
            "pi/pi": Owner(tool="ArgoCD", sources=chart, defined_in=parent),
            "other/x": Owner(tool="ArgoCD", sources=chart[:0], defined_in=parent),
            "plain/y": Owner(),
        }
    )


def access(lab, token="token"):
    host = lab.url.removeprefix("http://")
    found = {host: gitlab.Access(lab.url, token)}
    return found.get


def test_merge_requests_belong_to_the_applications_whose_files_they_change(lab):
    lab.open_as(
        "renovate-bot", "renovate/shop", "Update shop to 2", {"shop/d.yaml": deployment("shop:2")}
    )
    lab.open_as(
        "renovate-bot",
        "renovate/pi",
        "Update podinfo",
        {"apps/pi.yaml": "chart: podinfo\nversion: 2\n"},
    )
    lab.open_as("someone", "readme", "Docs", {"apps/pi.yaml": "chart: podinfo\nversion: 1\n# x\n"})
    lab.commit("develop", lab.head("main"), "d", {"shop/d.yaml": deployment("shop:3")})
    lab._open({"source_branch": "develop", "target_branch": "release", "title": "Elsewhere"})
    found = cluster(lab)
    merge_requests.attach(found, access(lab))
    assigned = {request.title: request.apps for request in found.merge_requests}
    # Docs names the chart only in an unchanged line, but diffs show context. It still counts.
    assert assigned == {
        "Update shop to 2": ["shop/web"],
        "Update podinfo": ["pi/pi"],
        "Docs": ["pi/pi"],
    }
    first = found.merge_requests[0]
    assert (first.author, first.branch, first.files) == (
        "renovate-bot",
        "renovate/shop",
        ["shop/d.yaml"],
    )
    assert "shop:2" in first.changes and first.url.endswith("/merge_requests/1")
    assert "owners" not in found.missing
    assert {method for method, _ in lab.requests} == {"GET"}


def test_repositories_without_access_are_named(lab):
    found = cluster(lab)
    merge_requests.attach(found, lambda _: None)
    host = lab.url.removeprefix("http://")
    assert [str(gap) for gap in found.missing["owners"]] == [
        f"Open merge requests in {host}/group/project are not checked: no GitLab access for {host}."
    ]
    found = cluster(lab)
    merge_requests.attach(found, access(lab, "wrong"))
    (gap,) = found.missing["owners"]
    assert str(gap).endswith("not checked: GitLab does not accept the token.")
    lab.close()
    found = cluster(lab)
    merge_requests.attach(found, access(lab, "secret-token"))
    (gap,) = found.missing["owners"]
    assert "GitLab is not reachable" in str(gap) and "secret-token" not in str(gap)


def test_the_merge_requests_for_an_image():
    def request(number, app, changes):
        return MergeRequest(repo="r", iid=number, title="t", apps=[app], changes=changes)

    found = [request(1, "a/x", "chart: other"), request(2, "a/x", "image: ghcr.io/team/shop:2")]
    found.append(request(3, "b/y", "image: ghcr.io/team/shop:2"))
    chosen = merge_requests.for_image(found, ["a/x"], "ghcr.io/team/shop:1@sha256:00")
    assert [request.iid for request in chosen] == [2, 1]
    chosen = merge_requests.for_image(found, ["a/x"], "localhost:5000/shop")
    assert [request.iid for request in chosen] == [2, 1]


def test_gitlab_errors_are_plain():
    with pytest.raises(GitLabError, match="not reachable"):
        gitlab.project(gitlab.Access("http://127.0.0.1:9", "t"), "group/project")


class Store(dict):
    """A keyring that notes what was read."""

    def __init__(self):
        super().__init__()
        self.reads = []

    def get(self, workspace_id, name):
        self.reads.append(name)
        return super().get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self[workspace_id, name] = value


def test_gitlab_tokens_come_from_the_keyring(workspace):
    store, ws = Store(), workspace
    ws = credentials.save(
        ws, store, credentials.gitlab_entry("Git.Example.org"), credentials.gitlab_value("t1")
    )
    ws = credentials.save(
        ws, store, "gitlab:lab:8080", credentials.gitlab_value("t2", "http://lab:80/")
    )
    ws = credentials.save(ws, store, "gitlab:broken", "not json")
    find = credentials.gitlab_access(ws, store)
    assert find("other.org") is None and store.reads == []
    assert find("git.example.org") == gitlab.Access("https://git.example.org", "t1")
    assert find("lab:8080") == gitlab.Access("http://lab:80", "t2")
    assert find("broken") is None
    assert "t1" not in repr(find("git.example.org"))


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (403, "The token has no right to read this project."),
        (404, "GitLab does not know this project, or the token may not see it."),
        (500, "GitLab answered with an error: 500"),
    ],
)
def test_refusals_of_gitlab_are_named(status, text):
    assert str(gitlab._refused(status)) == text


def test_every_query_of_a_cluster_looks_for_merge_requests(monkeypatch, lab):
    from hlidskjalf_core.cluster import connection, service
    from hlidskjalf_core.cluster.clusters import Cluster

    lab.open_as(
        "renovate-bot", "renovate/shop", "Update shop", {"shop/d.yaml": deployment("shop:2")}
    )
    monkeypatch.setattr(connection, "open_cluster", lambda *_: (None, None))
    monkeypatch.setattr(service.clusters, "context_of", lambda *_: None)
    monkeypatch.setattr(service.health, "collect", lambda *_: cluster(lab))
    entry = Cluster(name="c", kubeconfig="/kc", context="x", id="1")
    found = service.ask(None, entry, None, None, access(lab))
    assert [request.title for request in found.merge_requests] == ["Update shop"]
    assert service.ask(None, entry, None).missing["owners"], "without access, it is said"
