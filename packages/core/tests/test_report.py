# SPDX-License-Identifier: Apache-2.0
"""The content of the maintenance report, worked out from protocol and latest results."""

import datetime as dt
import json
import zoneinfo

import pytest
from hlidskjalf_core import storage
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change.models import (
    FOLLOW_UPS,
    Approval,
    ApprovedPlan,
    Check,
    Cve,
    End,
    FollowUp,
    ModuleBlock,
    Result,
)
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.models import Owner, Place
from hlidskjalf_core.cve.models import Finding
from hlidskjalf_core.cve.models import Report as CveReport
from hlidskjalf_core.cve.service import CLUSTER_CVES, CVES
from hlidskjalf_core.errors import WorkspaceError
from hlidskjalf_core.gitops import run as gitops
from hlidskjalf_core.gitops.models import (
    FollowUp as MergeFollowUp,
)
from hlidskjalf_core.gitops.models import (
    ImagePlan,
    MergeApproval,
    MergeEnd,
    MergePreflight,
    Opened,
    Vulnerability,
)
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.nodes.models import Drained, NodeRef
from hlidskjalf_core.report import build, design
from hlidskjalf_core.report.models import SCHEMA, Report
from hlidskjalf_core.text import Text
from test_change import cleared, database, make_plan

__all__ = ["database"]  # fixtures

NOW = dt.datetime(2026, 12, 15, 12, tzinfo=dt.UTC)
PERIOD = build.days(dt.date(2026, 12, 1), dt.date(2026, 12, 31), dt.UTC)
HOSTS = [Host("a", "10.0.0.1"), Host("b", exposed=True), Host("c")]
CLUSTERS = [Cluster(name="prod", kubeconfig="k", context="c", id="kube-system-id")]
SECRET = "Kn4rz-blau!"


def at(**delta):
    return NOW + dt.timedelta(**delta)


def update(database, name, host, *, approved_at, state="done", follow_up=True, **plan_values):
    """An approval for one server, with what became of it, written as the rollout would."""
    plan = make_plan(**plan_values).model_copy(update={"id": name * 32, "host": host})
    database.add_plan(plan.id, host, plan.created_at, plan.model_dump(mode="json"))
    approval = Approval(
        id=name,
        workspace="w",
        name="Beispiel",
        production=False,
        user="anna",
        approved_at=approved_at,
        items=[ApprovedPlan(plan=plan.id, host=host, preflight=cleared(plan))],
    )
    entry = database.add_entry
    entry(name, storage.APPROVAL, "", approved_at, approval.model_dump(mode="json"))
    entry(name, storage.BEGIN, "", approved_at, {})
    entry(name, storage.START, host, approved_at, {"job": name})
    result = {"state": state, "reason": "" if state == "done" else "exit 100", "exit_code": 0}
    entry(name, storage.RESULT, host, approved_at + dt.timedelta(minutes=3), result)
    if follow_up:
        checks = [Check(name=n, result=Result.PASSED, text=Text("…")) for n in FOLLOW_UPS]
        done = FollowUp(
            plan=plan.id, host=host, checked_at=approved_at, rebooted=False, checks=checks
        )
        entry(name, storage.FOLLOW_UP, host, approved_at, done.model_dump(mode="json"))
    end = End(state="done") if state == "done" else End(state="failed", host=host)
    entry(name, storage.END, "", approved_at + dt.timedelta(minutes=5), end.model_dump(mode="json"))
    return plan


def merge(database, name, *, approved_at, gone):
    plan = ImagePlan(
        id=name * 32,
        cluster="prod",
        cluster_id="kube-system-id",
        created_at=approved_at,
        app="shop",
        owner=Owner(tool="ArgoCD"),
        place=Place(kind="git"),
        image="podinfo:6.7.0",
        target="6.17.0",
        repo="git.example.org/team/shop",
        fixed=[Vulnerability(id=cve_id, package="openssl") for cve_id in gone],
    )
    database.add_cluster_plan(plan.id, "prod", approved_at, plan.model_dump(mode="json"))
    preflight = MergePreflight(plan=plan.id, cluster="prod", checked_at=approved_at, checks=[])
    approval = MergeApproval(
        id=name,
        workspace="w",
        name="Beispiel",
        production=False,
        user="anna",
        approved_at=approved_at,
        plan=plan.id,
        cluster="prod",
        preflight=preflight,
    )
    where = gitops.place("prod")
    entry = database.add_entry
    entry(name, gitops.APPROVAL, where, approved_at, approval.model_dump(mode="json"))
    opened = Opened(iid=7, url="https://git.example.org/team/shop/-/merge_requests/7", branch="b")
    entry(name, gitops.OPENED, where, approved_at, opened.model_dump(mode="json"))
    follow = MergeFollowUp(checked_at=approved_at, gone=gone, still=[], added=[])
    entry(name, gitops.FOLLOW_UP, where, approved_at, follow.model_dump(mode="json"))
    entry(name, gitops.END, where, approved_at, MergeEnd(state="done").model_dump(mode="json"))


def finding(cve_id, package, severity="HIGH", **more):
    return Finding(id=cve_id, package=package, installed="1", severity=severity, **more)


def save_report(database, host, *findings, kind=CVES):
    found = CveReport(findings=list(findings), database_at=at(hours=-2))
    database.replace_snapshot(host, kind, NOW, found.model_dump(mode="json"))


@pytest.fixture
def filled(database):
    fixes = [Cve(id="CVE-2026-1", package="libc6"), Cve(id="CVE-2026-2", package="libc6")]
    update(database, "u1", "a", approved_at=at(days=-3), fixed=fixes)
    # The same vulnerability fixed again on another server counts once.
    update(database, "u2", "c", approved_at=at(days=-2), fixed=fixes[:1], follow_up=False)
    update(database, "u3", "b", approved_at=at(days=-1), state="failed", fixed=fixes)
    # Before the period.
    update(database, "u0", "a", approved_at=at(days=-30), fixed=[Cve(id="CVE-2025-9", package="x")])
    merge(database, "m1", approved_at=at(days=-1), gone=["CVE-2026-7", "CVE-2026-8"])
    save_report(
        database,
        "a",
        finding("CVE-2026-3", "openssl", "CRITICAL", fixed="3.0.2", exploited=True),
        finding("CVE-2026-3", "libssl3", "CRITICAL", fixed="3.0.2", exploited=True),
        finding("CVE-2026-4", "zlib", "LOW"),
    )
    save_report(database, "b", finding("CVE-2026-4", "zlib", "LOW"), finding("CVE-2026-5", "tar"))
    save_report(database, "prod", finding("CVE-2026-6", "musl", image="shop"), kind=CLUSTER_CVES)
    # The output of a job stays with the job.
    database.add_job("job-x", "a", NOW, {"action": "update"}, "u1-job")
    database.finish_job(
        "job-x", NOW, {"state": "done", "reason": "", "exit_code": 0, "output": SECRET}
    )
    return database


def make(workspace, database):
    return build.build(workspace, database, PERIOD, now=NOW, hosts=HOSTS, clusters=CLUSTERS)


def test_what_was_done_in_the_period(workspace, filled):
    report = make(workspace, filled)
    assert [(c.approval, c.place, c.state) for c in report.done] == [
        ("u1", "a", "done"),
        ("u2", "c", "done"),
        ("u3", "b", "failed"),
        ("m1", "prod", "done"),
    ]
    first, second, failed, merged = report.done
    assert first.fixed == ["CVE-2026-1", "CVE-2026-2"] and first.confirmed
    assert second.fixed == ["CVE-2026-1"] and not second.confirmed
    assert failed.fixed == [] and str(failed.reason) == "exit 100"
    assert merged.kind == "merge_request" and merged.confirmed
    assert merged.url.endswith("/merge_requests/7")
    assert str(merged.what) == "Merge request for shop: podinfo:6.7.0 to 6.17.0"
    assert str(first.what) == "Packages updated: 1"
    assert first.approved_by == "anna"


def test_servers_after_a_stop_are_named_with_the_reason(workspace, database):
    update(database, "s1", "a", approved_at=at(hours=-1), state="failed", follow_up=False)
    approval = database.entry("s1", storage.APPROVAL)
    later = make_plan().model_copy(update={"id": "z" * 32, "host": "b"})
    database.add_plan(later.id, "b", later.created_at, later.model_dump(mode="json"))
    item = {"plan": later.id, "host": "b", "preflight": cleared(later).model_dump(mode="json")}
    approval["items"].append(item)
    database.add_entry("s2", storage.APPROVAL, "", at(hours=-1), approval | {"id": "s2"})
    database.add_entry("s2", storage.END, "", at(hours=-1), {"state": "failed", "host": "a"})
    report = make(workspace, database)
    untouched = [c for c in report.done if c.approval == "s2" and c.place == "b"]
    assert [(c.state, str(c.reason)) for c in untouched] == [
        ("untouched", "The change had stopped before this server.")
    ]


def test_the_numbers_match_the_protocol_and_the_vulnerabilities(workspace, filled):
    summary = make(workspace, filled).summary
    assert summary.changes == {"done": 3, "failed": 1}
    # CVE-2026-1 twice, CVE-2026-2, and the two of the merge request. Not the one from before.
    assert summary.fixed == 4
    assert summary.confirmed == 4  # CVE-2026-1 was confirmed on a, which is enough
    # CVE-2026-3 in two packages once, CVE-2026-4 on two servers once.
    assert summary.open == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 0}
    assert summary.exploited == 1
    assert summary.servers == 3 and summary.clusters == 1


def test_open_vulnerabilities_name_all_places_and_packages(workspace, filled):
    found = {entry.id: entry for entry in make(workspace, filled).open}
    assert list(found)[0] == "CVE-2026-3"  # exploited and critical first
    assert found["CVE-2026-3"].packages == ["libssl3", "openssl"]
    assert found["CVE-2026-3"].fix == "3.0.2"
    assert found["CVE-2026-4"].places == ["a", "b"] and found["CVE-2026-4"].exposed
    assert found["CVE-2026-6"].places == ["prod"]
    assert not found["CVE-2026-3"].exposed


def test_what_was_not_checked_is_named_once_per_place(workspace, filled):
    report = make(workspace, filled)
    places = [(entry.place, str(entry.text)) for entry in report.unchecked]
    assert ("a", "The server was not queried yet.") in places
    assert ("prod", "The cluster was not queried yet.") in places
    assert len(places) == len(set(places))
    assert report.summary.unchecked == len(places)
    assert report.summary.levels == {"unknown": 4}
    assert {server.name: server.matched_at for server in report.servers}["c"] is None
    assert report.servers[0].address == "10.0.0.1"
    assert [server.exposed for server in report.servers] == [False, True, False]


def test_raw_data_has_a_schema_and_no_output_of_jobs(workspace, filled, tmp_path):
    report = make(workspace, filled)
    path = tmp_path / "report.json"
    build.save_json(report, path)
    data = json.loads(path.read_text())
    assert data["schema_version"] == SCHEMA
    assert data["workspace"] == "Beispiel"
    assert SECRET not in path.read_text()
    assert path.stat().st_mode & 0o077 == 0
    assert Report.model_validate(data) == report


def test_blocks_and_nodes(workspace, database):
    modules = [ModuleBlock(name="tls", cves=["CVE-2026-145930"])]
    update(
        database, "b1", "a", approved_at=at(hours=-1), action="block", changes=[], modules=modules
    )
    report = make(workspace, database)
    (change,) = report.done
    assert change.kind == "block"
    assert str(change.what) == "Kernel modules blocked: tls"
    assert change.fixed == []


def test_an_empty_workspace(workspace, database):
    report = build.build(workspace, database, PERIOD, now=NOW, hosts=[], clusters=[])
    assert report.done == [] and report.open == [] and report.unchecked == []
    assert report.summary.levels == {} and report.database_at is None


def test_the_previous_month_in_local_time():
    zone = zoneinfo.ZoneInfo("Europe/Berlin")
    period = build.previous_month(dt.date(2026, 3, 10), zone)
    assert period.start == dt.datetime(2026, 2, 1, tzinfo=zone)
    assert period.end == dt.datetime(2026, 3, 1, tzinfo=zone)
    assert dt.datetime(2026, 2, 28, 23, 30, tzinfo=zone) in period
    assert dt.datetime(2026, 3, 1, tzinfo=zone) not in period
    january = build.previous_month(dt.date(2026, 1, 31), zone)
    assert january.start.date() == dt.date(2025, 12, 1)


def test_what_needs_attention_besides_vulnerabilities(workspace, database, documents):
    database.add_snapshot("a", "host", NOW, documents["ubuntu2404_full"])
    plan = update(database, "n1", "b", approved_at=at(hours=-2), state="failed", follow_up=False)
    node = NodeRef(cluster="prod", cluster_id="kube-system-id", node="b", nodes=3)
    drained = Drained(workloads=["Deployment shop/web"]).model_dump(mode="json")
    cordoned = {"node": node.model_dump(mode="json"), **drained}
    database.add_entry("n1", storage.CORDONED, "b", at(hours=-2), cordoned)
    report = make(workspace, database)
    (change,) = report.done
    assert (change.node, change.cluster) == ("b", "prod") and plan.host == "b"
    found = {(entry.place, entry.area) for entry in report.attention}
    assert ("prod", "node") in found
    assert {place for place, _ in found} == {"a", "prod"}
    assert all(entry.level in ("red", "yellow") for entry in report.attention)
    assert not any(entry.area == "cves" for entry in report.attention)
    server = report.servers[0]
    assert server.reachable and server.system and server.kernel


def test_the_design_comes_from_the_workspace_file(workspace):
    assert design.logo(workspace) == ""
    path = workspace.root / "workspace.yaml"
    text = path.read_text()
    path.write_text(text + "report:\n  color: red\n")
    with pytest.raises(WorkspaceError, match="report.color"):
        workspaces.load(workspace.root)
    (workspace.root / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    path.write_text(text + "report:\n  company: ACME\n  logo: logo.svg\n  color: '#112233'\n")
    loaded = workspaces.load(workspace.root)
    assert loaded.config.report.company == "ACME"
    assert design.logo(loaded).startswith("data:image/svg+xml;base64,")
    for name, problem in (
        ("logo.gif", "must be a PNG"),
        ("../x.png", "must be inside"),
        ("missing.png", "cannot be read"),
        ("big.png", "larger than 1 MB"),
    ):
        (workspace.root / "logo.gif").write_bytes(b"GIF")
        (workspace.root / "big.png").write_bytes(b"0" * (design.LARGEST + 1))
        path.write_text(text + f"report:\n  logo: {name}\n")
        with pytest.raises(WorkspaceError, match=problem):
            design.logo(workspaces.load(workspace.root))
