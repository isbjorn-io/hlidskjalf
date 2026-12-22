# SPDX-License-Identifier: Apache-2.0
"""Image updates by merge request: plan, checks, approval, opening and what became of it."""

from __future__ import annotations

import datetime as dt

import pytest
from gitlab import GitLab
from hlidskjalf_core import gitlab
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change.models import Result
from hlidskjalf_core.cluster import clusters, service
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.models import ClusterSnapshot, Image, MergeRequest, Owner, Place
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Finding, Report
from hlidskjalf_core.errors import ChangeError, CveError
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.gitops import plan as plans
from hlidskjalf_core.gitops import run

OLD, NEW = "ghcr.io/team/shop:1.0", "ghcr.io/team/shop:1.1"
APP = "web/shop"
MANIFEST = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      containers:
        - name: shop
          image: {OLD}
        - name: helper
          image: "busybox:1.37"  # stays
"""


def finding(cve_id, image=OLD, severity="HIGH", package="openssl"):
    return Finding(id=cve_id, package=package, installed="1", severity=severity, image=image)


@pytest.fixture
def lab(tmp_path):
    found = GitLab(tmp_path / "git", {"shop/deploy.yaml": MANIFEST, "shop/README.md": OLD})
    yield found
    found.close()


def repo_of(lab):
    return f"{lab.url}/group/project.git"


def access_for(lab, token="token"):
    host = lab.url.removeprefix("http://")
    return {host: gitlab.Access(lab.url, token)}.get


def owner(lab, path="shop", revision="main"):
    git = Place(kind="git", repo=repo_of(lab), path=path, revision=revision)
    return Owner(tool="ArgoCD", kind="Application", name="argocd/shop", sources=[git])


def snapshot(lab, images=(OLD,), number="7", **more):
    found = [
        Image(name=name, digest=f"ghcr.io/team/shop@sha256:{i}", platform="linux/amd64", apps=[APP])
        for i, name in enumerate(images)
    ]
    owners = {APP: owner(lab), **more.pop("owners", {})}
    return ClusterSnapshot(id=number, version="v1.37.4", owners=owners, images=found, **more)


def save(database, snapshot, name="prod", at=None):
    at = at or dt.datetime.now(dt.UTC)
    database.add_snapshot(name, service.CLUSTER, at, snapshot.model_dump(mode="json"))


def report(database, *findings, name="prod", at=None):
    at = at or dt.datetime.now(dt.UTC)
    data = Report(findings=list(findings)).model_dump(mode="json")
    database.replace_snapshot(name, cve.CLUSTER_CVES, at, data)


@pytest.fixture
def setup(workspace, registry, lab):
    for name, number in (("prod", "7"), ("test", "8")):
        clusters.add(workspace, Cluster(name=name, kubeconfig="/kc", context=name, id=number))
    database = registry.database(workspace)
    save(database, snapshot(lab))
    report(database, finding("CVE-1"), finding("CVE-2"))
    yield workspace, database
    database.close()


def examine_with(*findings):
    asked = []

    def examine(image, platform):
        asked.append((image, platform))
        return Report(findings=list(findings))

    examine.asked = asked
    return examine


def make(setup, lab, tag="1.1", **more):
    workspace, database = setup
    more.setdefault("examine", examine_with(finding("CVE-2", NEW), finding("CVE-9", NEW)))
    return plans.make(
        workspace,
        database,
        cluster="prod",
        app=APP,
        image=OLD,
        tag=tag,
        gitlab_access=access_for(lab),
        **more,
    )


# --- plan -----------------------------------------------------------------------


def test_the_plan_changes_one_line_and_names_what_it_fixes(setup, lab):
    examine = examine_with(finding("CVE-2", NEW), finding("CVE-9", NEW))
    plan = make(setup, lab, examine=examine)
    assert plan.executable and plan.target == NEW and plan.branch == "main"
    ((file,),) = [[edit.path for edit in plan.files]]
    assert file == "shop/deploy.yaml"
    (edit,) = plan.files[0].edits
    assert (edit.line, edit.old, edit.new) == (
        10,
        f"          image: {OLD}\n",
        f"          image: {NEW}\n",
    )
    assert f"-          image: {OLD}" in plan.diff and f"+          image: {NEW}" in plan.diff
    assert plan.diff.count("\n-") == 1 and plan.diff.count("\n+") == 2  # with the +++ line
    assert [v.id for v in plan.fixed] == ["CVE-1"]
    assert [v.id for v in plan.remaining] == ["CVE-2"]
    assert [v.id for v in plan.added] == ["CVE-9"]
    assert examine.asked == [(NEW, "linux/amd64")]
    assert plan.source_branch == "hlidskjalf/web-shop-1.1" and plan.clusters == []
    assert plans.load(setup[1], plan.id) == plan
    assert {method for method, _ in lab.requests} == {"GET"}


def test_other_clusters_from_the_same_place_are_named(setup, lab):
    save(setup[1], snapshot(lab, number="8"), "test")
    assert make(setup, lab).clusters == ["test"]


def test_the_head_branch_is_the_default_branch(setup, lab):
    save(setup[1], snapshot(lab, owners={APP: owner(lab, "./shop/", "HEAD")}))
    plan = make(setup, lab)
    assert plan.branch == "main" and plan.executable


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"tag": "1.1 x"}, "1.1 x is not a valid tag."),
        ({"tag": "1.0"}, "The image already has this tag."),
        ({"path": "elsewhere"}, "No line below elsewhere sets ghcr.io/team/shop:1.0."),
        ({"tool": "Helm"}, "Only applications that ArgoCD or Flux deploy from Git"),
        ({"access": None}, "There is no GitLab access for"),
        ({"image": "ghcr.io/team/other:1"}, "ghcr.io/team/other:1 does not run in web/shop."),
    ],
)
def test_without_a_change_there_is_a_reason(setup, lab, change, problem):
    found = owner(lab, change.get("path", "shop"))
    if "tool" in change:
        found = Owner(tool=change["tool"], name="web/shop")
    save(setup[1], snapshot(lab, owners={APP: found}))
    workspace, database = setup
    plan = plans.make(
        workspace,
        database,
        cluster="prod",
        app=APP,
        image=change.get("image", OLD),
        tag=change.get("tag", "1.1"),
        gitlab_access=(lambda _: None) if "access" in change else access_for(lab),
    )
    assert not plan.executable and str(plan.problem).startswith(problem)


def test_a_pinned_digest_is_not_guessed():
    with pytest.raises(ValueError):
        plans.target_of("shop@sha256:00", "2")
    assert plans.target_of("localhost:5000/team/shop", "2") == "localhost:5000/team/shop:2"
    assert plans.target_of("shop:1", "2") == "shop:2"


def test_an_open_merge_request_with_the_same_change_is_used(setup, lab):
    request = MergeRequest(
        repo="r",
        iid=4,
        title="Update shop",
        author="renovate-bot",
        apps=[APP],
        changes=f"+image: {NEW}",
    )
    save(setup[1], snapshot(lab, merge_requests=[request]))
    plan = make(setup, lab)
    assert plan.reuse.iid == 4 and plan.checks == ("cluster", "owner", "merge_request")


def test_vulnerabilities_unknown_are_said(setup, lab):
    def broken(image, platform):
        raise CveError("Trivy failed: {reason}", reason="manifest unknown")

    plan = make(setup, lab, examine=broken)
    assert plan.executable and not plan.compared
    assert "could not be examined" in str(plan.gaps[0])


# --- checks, approval and opening -----------------------------------------------


def checked(setup, lab, plan, token="token"):
    return run.preflight(setup[0], setup[1], plan, access_for(lab, token))


def test_the_merge_request_contains_only_the_planned_line(setup, lab):
    workspace, database = setup
    plan = make(setup, lab)
    shown = checked(setup, lab, plan)
    assert [(c.name, str(c.text)) for c in shown.checks if c.result is not Result.PASSED] == []
    approval = run.approve(workspace, database, shown)
    opened = run.carry_out(workspace, database, approval.id, access_for(lab))
    assert (opened.iid, opened.branch, opened.reused) == (1, plan.source_branch, False)
    diff = lab.git("diff", "main", plan.source_branch)
    changed = [
        line for line in diff.splitlines() if line[:1] in "+-" and line[:3] not in ("+++", "---")
    ]
    assert changed == [f"-          image: {OLD}", f"+          image: {NEW}"]
    (request,) = lab.merge_requests
    assert request["state"] == "opened" and request["remove_source_branch"]
    assert "CVE-1" in request["description"] and "does not merge" in request["description"]
    entry = run.record(database, approval.id)
    assert entry.written.as_planned and entry.opened.iid == 1 and entry.end is None
    assert not [path for _, path in lab.requests if path.endswith("/merge")], "never merged"
    with pytest.raises(ChangeError, match="used already"):
        run.carry_out(workspace, database, approval.id, access_for(lab))


def test_a_production_workspace_needs_its_name(setup, lab):
    workspace, database = setup
    file = YamlFile(workspace.root / workspaces.WORKSPACE_FILE)
    file.data["production"] = True
    file.save()
    shown = checked(setup, lab, make(setup, lab))
    with pytest.raises(ChangeError, match="name has to be typed"):
        run.approve(workspace, database, shown, typed_name="falsch")
    assert run.approve(workspace, database, shown, typed_name="Beispiel").production


def test_a_token_that_may_only_read_blocks(setup, lab):
    lab.scopes = ["read_api"]
    shown = checked(setup, lab, make(setup, lab))
    rights = next(c for c in shown.checks if c.name == "rights")
    assert rights.result is Result.BLOCKED and "scope api" in str(rights.text)
    with pytest.raises(ChangeError, match="not cleared"):
        run.approve(setup[0], setup[1], shown)


def test_a_file_changed_after_the_plan_blocks_even_after_the_approval(setup, lab):
    workspace, database = setup
    plan = make(setup, lab)
    approval = run.approve(workspace, database, checked(setup, lab, plan))
    lab.commit("main", lab.head("main"), "other", {"shop/deploy.yaml": MANIFEST + "# x\n"})
    with pytest.raises(ChangeError, match="has changed since the plan"):
        run.carry_out(workspace, database, approval.id, access_for(lab))
    assert run.record(database, approval.id).end.state == "failed"
    assert lab.merge_requests == []


def test_an_existing_branch_blocks(setup, lab):
    plan = make(setup, lab)
    lab.commit(plan.source_branch, lab.head("main"), "x", {"shop/README.md": "x"})
    branch = next(c for c in checked(setup, lab, plan).checks if c.name == "branch")
    assert branch.result is Result.BLOCKED


def test_old_cluster_data_blocks(setup, lab):
    plan = make(setup, lab)
    save(setup[1], snapshot(lab), at=dt.datetime.now(dt.UTC) - dt.timedelta(hours=2))
    setup[1]._connection.execute(
        "DELETE FROM snapshots WHERE kind = ? AND collected_at > ?",
        (service.CLUSTER, (dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)).isoformat()),
    )
    cluster = next(c for c in checked(setup, lab, plan).checks if c.name == "cluster")
    assert cluster.result is Result.BLOCKED and "minutes old" in str(cluster.text)


def test_the_existing_merge_request_is_used_without_writing(setup, lab):
    workspace, database = setup
    lab.open_as(
        "renovate-bot",
        "renovate/shop",
        "Update shop",
        {"shop/deploy.yaml": MANIFEST.replace(OLD, NEW)},
    )
    request = MergeRequest(
        repo="r", iid=1, title="Update shop", apps=[APP], changes=f"+image: {NEW}"
    )
    save(database, snapshot(lab, merge_requests=[request]))
    plan = make(setup, lab)
    approval = run.approve(workspace, database, checked(setup, lab, plan))
    opened = run.carry_out(workspace, database, approval.id, access_for(lab))
    assert opened.reused and opened.iid == 1
    assert [m for m, _ in lab.requests if m != "GET"] == []


# --- what became of it ----------------------------------------------------------


def opened(setup, lab):
    workspace, database = setup
    plan = make(setup, lab)
    approval = run.approve(workspace, database, checked(setup, lab, plan))
    run.carry_out(workspace, database, approval.id, access_for(lab))
    return approval.id


def test_after_the_merge_the_rollout_and_the_vulnerabilities_are_followed(setup, lab):
    workspace, database = setup
    name = opened(setup, lab)
    assert run.follow(workspace, database, access_for(lab)) == []
    lab.merge(1)
    assert run.follow(workspace, database, access_for(lab)) == [name]
    assert run.record(database, name).merged_at
    run.follow(workspace, database, access_for(lab))
    assert run.record(database, name).rolled_out_at is None, "the old image still runs"
    save(database, snapshot(lab, images=(NEW,)))
    run.follow(workspace, database, access_for(lab))
    entry = run.record(database, name)
    assert entry.rolled_out_at and entry.follow_up is None, "the vulnerabilities are older"
    report(database, finding("CVE-2", NEW))
    run.follow(workspace, database, access_for(lab))
    entry = run.record(database, name)
    assert entry.follow_up.gone == ["CVE-1 (openssl)"] and entry.follow_up.passed
    assert entry.end.state == "done"
    assert run.follow(workspace, database, access_for(lab)) == []


def test_vulnerabilities_that_stay_are_a_failure(setup, lab):
    workspace, database = setup
    name = opened(setup, lab)
    lab.merge(1)
    run.follow(workspace, database, access_for(lab))
    save(database, snapshot(lab, images=(NEW,)))
    run.follow(workspace, database, access_for(lab))
    report(database, finding("CVE-1", NEW))
    run.follow(workspace, database, access_for(lab))
    entry = run.record(database, name)
    assert entry.end.state == "failed" and str(entry.end.reason) == "Still present: CVE-1 (openssl)"


def test_a_closed_merge_request_ends_it(setup, lab):
    workspace, database = setup
    name = opened(setup, lab)
    lab.merge_requests[0]["state"] = "closed"
    run.follow(workspace, database, access_for(lab))
    assert run.record(database, name).end.state == "closed"


def test_a_rollout_that_does_not_come_fails(setup, lab, monkeypatch):
    workspace, database = setup
    name = opened(setup, lab)
    lab.merge(1)
    run.follow(workspace, database, access_for(lab))
    monkeypatch.setattr(run, "ROLLOUT", dt.timedelta(0))
    run.follow(workspace, database, access_for(lab))
    entry = run.record(database, name)
    assert entry.end.state == "failed" and "did not run" in str(entry.end.reason)


def test_the_tag_of_an_open_merge_request_is_suggested():
    request = MergeRequest(
        repo="r", iid=1, title="t", apps=[APP], changes=f"-  image: {OLD}\n+  image: {NEW}\n"
    )
    assert plans.suggested_tag([request], APP, OLD) == "1.1"
    assert plans.suggested_tag([request], "other/app", OLD) == ""
    assert plans.suggested_tag([request], APP, "ghcr.io/team/shopping:1") == ""


def test_a_vulnerability_fixed_in_one_package_may_stay_in_another(setup, lab):
    workspace, database = setup
    report(database, finding("CVE-1"), finding("CVE-1", package="zlib"))
    plan = make(setup, lab, examine=examine_with(finding("CVE-1", NEW, package="zlib")))
    assert [(v.id, v.package) for v in plan.fixed] == [("CVE-1", "openssl")]
    approval = run.approve(workspace, database, checked(setup, lab, plan))
    run.carry_out(workspace, database, approval.id, access_for(lab))
    lab.merge(1)
    run.follow(workspace, database, access_for(lab))
    save(database, snapshot(lab, images=(NEW,)))
    run.follow(workspace, database, access_for(lab))
    report(database, finding("CVE-1", NEW, package="zlib"))
    run.follow(workspace, database, access_for(lab))
    entry = run.record(database, approval.id)
    assert entry.follow_up.gone == ["CVE-1 (openssl)"] and entry.follow_up.still == []
    assert entry.end.state == "done"
