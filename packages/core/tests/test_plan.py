# SPDX-License-Identifier: Apache-2.0
"""Plans: reading what apt and dnf say, and what an update does to the vulnerabilities.

The files in previews/ are recorded from Ubuntu 24.04, AlmaLinux 9 and Fedora 44.
"""

import datetime as dt
from pathlib import Path

import pytest
from hlidskjalf_core.change import forecast, jobs, plan, worker
from hlidskjalf_core.change.models import Change, Plan
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import HOST, PACKAGES
from hlidskjalf_core.cve import feeds, packages
from hlidskjalf_core.cve.models import Finding
from hlidskjalf_core.cve.service import CVES
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.storage import Database
from test_cve import ALMA, DEBIAN, NEW, OLD, Trivy, hit, host, listed

NOW = dt.datetime.now(dt.UTC)


def recorded(name):
    return (Path(__file__).parent / "previews" / f"{name}.txt").read_text()


def upgrade(name, old, new, arch="x86_64", action="upgrade", source=""):
    return Change(action=action, name=name, arch=arch, old=old, new=new, source=source)


def make(*changes, **more):
    values = {"manager": "apt", "scope": "security", "changes": list(changes)} | more
    return Plan(id="0" * 32, host="a", created_at=NOW, **values)


# --- dnf ----------------------------------------------------------------------


@pytest.fixture
def rpm(monkeypatch):
    monkeypatch.setattr(worker, "_rpm_versions", lambda name: ["0:1-1"])


@pytest.mark.parametrize(
    ("name", "counts"),
    [
        ("dnf4-upgrade", {"install": 4, "upgrade": 32}),
        ("dnf4-swap", {"install": 4, "remove": 1}),
        ("dnf5-upgrade", {"install": 10, "upgrade": 232}),
        ("dnf5-swap", {"install": 7, "upgrade": 1, "remove": 1}),
    ],
)
def test_dnf_tables(rpm, name, counts):
    changes, skipped = worker.read_dnf(recorded(name))
    found = {}
    for change in changes:
        found[change["action"]] = found.get(change["action"], 0) + 1
        assert ":" in (change["new"] or change["old"]), "always with the epoch"
        worker.check(
            {
                **make().question(),
                "action": "update",
                "changes": [change],
            }
        )
    assert found == counts and skipped == []


def test_dnf_details(rpm):
    changes, _ = worker.read_dnf(recorded("dnf5-swap"))
    by_name = {change["name"]: change for change in changes}
    assert by_name["vim-data"]["old"] == "2:9.2.240-1.fc44"
    assert by_name["vim-minimal"]["action"] == "remove" and by_name["vim-minimal"]["new"] == ""
    changes, _ = worker.read_dnf(recorded("dnf4-upgrade"))
    by_name = {change["name"]: change for change in changes}
    assert by_name["glibc"]["new"] == "0:2.34-290.el9_9.3" and by_name["glibc"]["old"] == "0:1-1"
    assert by_name["openssl"]["new"] == "1:3.5.10-1.el9_9"


DNF4 = """Dependencies resolved.
====================
 Package  Arch  Version  Repository  Size
====================
Installing:
 a-package-with-an-extraordinarily-long-name
          noarch  1.0-2.el9  appstream  10 k
     replacing  old-name.x86_64 0.9-1.el9
Removing:
 kernel-core  x86_64  5.14.0-1.el9  @baseos  60 M
{more}
Transaction Summary
====================
Install  1 Package
Remove   {removed} Package
{rest}
"""


@pytest.mark.parametrize(
    ("name", "download", "extra"),
    [("dnf4-upgrade", 117, 234), ("dnf5-upgrade", 240, 209), ("dnf5-swap", 11, 43)],
)
def test_sizes_of_dnf(name, download, extra):
    mib = 1024**2
    found = worker._dnf_sizes(recorded(name))
    assert found == {"download": download * mib, "extra": extra * mib}


def test_other_sizes(monkeypatch):
    assert worker._dnf_sizes("Total size: 8.5 M\nInstalled size: 20 M") == {
        "download": 0,
        "extra": 17 * 1024**2,
    }
    assert worker._dnf_sizes("nothing") == {"download": None, "extra": None}


def test_sizes_and_sources_of_apt(monkeypatch):
    show = """Package: a
Source: src (1.0)
Version: 2
Installed-Size: 300
Size: 1000

Package: b
Version: 3
Installed-Size: 50
Size: 500
"""
    monkeypatch.setattr(
        worker, "_lines", lambda c: show.splitlines() if c[0] == "apt-cache" else ["100"]
    )
    changes = [
        worker._change("upgrade", "a", "amd64", "1", "2", ""),
        worker._change("install", "b", "all", "", "3", ""),
    ]
    assert worker._apt_details(changes) == {"download": 1500, "extra": 250 * 1024}
    assert [change["source"] for change in changes] == ["src (1.0)", "b"]
    changes[1]["new"] = "4"
    assert worker._apt_details(changes) == {"download": None, "extra": None}


@pytest.mark.parametrize(
    "command",
    [
        "apt-get --assume-no install a=1",
        "apt-get -o Debug::NoLocking=true install a=1",
        "apt-get upgrade",
        "apt-get --yes install check",
        "apt-get --assume-no --simulate install update",
        "dnf --assumeno upgrade",
        "dnf --setopt=*.metadata_expire=-1 --assumeno upgrade",
        "dnf upgrade check",
        "dpkg --configure -a",
        "rpm -i x",
    ],
)
def test_planning_can_only_run_harmless_commands(monkeypatch, command):
    monkeypatch.setattr(worker.subprocess, "run", lambda *_, **__: pytest.fail("was started"))
    with pytest.raises(worker.Impossible):
        worker._output(command.split(), 1)


def test_all_commands_of_a_plan_are_allowed(monkeypatch):
    started = []

    def run(command, **_):
        started.append(command)
        return worker.subprocess.CompletedProcess(command, 0, b"")

    monkeypatch.setattr(worker.subprocess, "run", run)
    for manager, (refresh, preview) in worker.MANAGERS.items():
        refresh()
        assert preview(make(manager=manager, scope="all").question())["changes"] == []
    worker._apt_broken()
    worker._dnf_broken()
    assert ["apt-get", "--simulate", "--with-new-pkgs", "upgrade"] in started
    for command in started:
        if command[0] in ("apt-get", "dnf") and command[-1] not in ("list", "update"):
            assert {"--simulate", "makecache", "check", "--setopt=tsflags=test"} & set(command)


def test_held_packages_are_left_out(monkeypatch):
    asked = []

    def simulate(command):
        asked.append(command)
        names = ["a"] if command[0] == "install" else ["a", "linux-image-generic", "linux-image-7"]
        action = {"linux-image-7": "install"}
        return [worker._change(action.get(n, "upgrade"), n, "all", "1", "2", "") for n in names], []

    monkeypatch.setattr(worker, "_simulate", simulate)
    monkeypatch.setattr(worker, "_lines", lambda command: [])
    monkeypatch.setattr(worker, "_output", lambda *_: (0, ""))
    found = worker.preview_apt(make(scope="all", exclude=["linux-image-g*"]).question())
    assert [change["name"] for change in found["changes"]] == ["a"]
    assert found["skipped"] == [{"name": "linux-image-generic", "reason": "excluded"}]
    assert asked[-1] == ["install", "--no-remove", "a:all=2"]


def test_replaced_names_wrapped_lines_and_old_kernels(rpm):
    changes, _ = worker.read_dnf(DNF4.format(more="", removed=1, rest=""))
    assert [(c["action"], c["name"], c["old"], c["new"]) for c in changes] == [
        ("remove", "old-name", "0:0.9-1.el9", ""),
        ("install", "a-package-with-an-extraordinarily-long-name", "", "0:1.0-2.el9"),
        ("remove", "kernel-core", "0:5.14.0-1.el9", ""),
    ]


@pytest.mark.parametrize(
    "values",
    [
        {"more": "", "removed": 2, "rest": ""},
        {"more": " half of an entry", "removed": 1, "rest": ""},
        {"more": "Enabling module streams:\n nodejs 20", "removed": 1, "rest": ""},
        {"more": "Something new:\n a noarch 1-1 repo 1 k", "removed": 1, "rest": ""},
        {"more": "", "removed": 1, "rest": "Downgrade  1 Package"},
    ],
)
def test_nothing_that_is_not_understood_is_left_out(rpm, values):
    with pytest.raises(worker.Impossible):
        worker.read_dnf(DNF4.format(**values))


def test_updates_that_dnf_skips_are_named(rpm):
    more = "Skipping packages with broken dependencies:\n b noarch 1-1 repo 1 k"
    _, skipped = worker.read_dnf(DNF4.format(more=more, removed=1, rest="Skip 1 Package"))
    assert skipped == [{"name": "b", "reason": "kept_back"}]


@pytest.mark.parametrize(
    ("code", "text", "problem"),
    [
        (0, "Metadata cache created.", ""),
        (0, "Failed to download metadata", "Failed"),
        (1, "x", "x"),
    ],
)
def test_refreshing_dnf(monkeypatch, code, text, problem):
    monkeypatch.setattr(worker, "_output", lambda *_: (code, text))
    assert worker.refresh_dnf().startswith(problem) and bool(worker.refresh_dnf()) == bool(problem)


# --- apt ----------------------------------------------------------------------

KEPT = """Reading state information...
The following packages have been kept back:
  curl libcurl4t64:i386
The following upgrades have been deferred due to phasing:
  dpkg
The following packages will be upgraded:
  a
Inst a [1] (2 Debian:13/stable [amd64])
Inst b:i386 [1:1-1] (1:2-1 Debian:13/stable, Debian-Security:13/stable-security [i386]) []
Inst c (3 Debian:13/stable [all])
Remv gone [4]
Conf a (2 Debian:13/stable [amd64])
"""


def test_apt_simulation(monkeypatch):
    monkeypatch.setattr(worker, "_dpkg_arch", lambda name: "amd64")
    monkeypatch.setattr(worker, "_output", lambda *_: (0, KEPT))
    changes, skipped = worker._simulate(["upgrade"])
    assert [(c["action"], c["name"], c["arch"], c["old"], c["new"]) for c in changes] == [
        ("upgrade", "a", "amd64", "1", "2"),
        ("upgrade", "b", "i386", "1:1-1", "1:2-1"),
        ("install", "c", "all", "", "3"),
        ("remove", "gone", "amd64", "4", ""),
    ]
    assert [(entry["name"], entry["reason"]) for entry in skipped] == [
        ("curl", "kept_back"),
        ("libcurl4t64", "kept_back"),
        ("dpkg", "phased"),
    ]
    monkeypatch.setattr(worker, "_output", lambda *_: (0, recorded("apt-upgrade")))
    assert len(worker._simulate(["upgrade"])[0]) == recorded("apt-upgrade").count("\nInst ")


@pytest.mark.parametrize("line", ["Inst something new", "Remv something new"])
def test_unknown_lines_of_apt(monkeypatch, line):
    monkeypatch.setattr(worker, "_output", lambda *_: (0, line))
    with pytest.raises(worker.Impossible):
        worker._simulate(["upgrade"])


def test_a_later_ordinary_update_still_counts_as_security(monkeypatch):
    policy = recorded("apt-policy") + (
        "point:\n  Installed: 1\n  Version table:\n     3 500\n        500 x stable/main amd64\n"
        "     2 500\n        500 x stable-security/main amd64\n *** 1 100\n        100 status\n"
        "plain:\n  Installed: 2\n  Version table:\n     3 500\n        500 x stable/main amd64\n"
        " *** 2 100\n        500 x stable-security/main amd64\n"
    )
    monkeypatch.setattr(worker, "_lines", lambda command: policy.splitlines())
    assert worker._security_updates(["x"]) == {"dpkg", "login", "point"}


def test_the_exact_versions_can_need_more_packages():
    one, two = ({"action": "upgrade", "name": n, "arch": "all", "new": "2"} for n in "ab")
    assert worker._settle([one], lambda known: [one, two]) == [one, two]
    assert worker._settle([], None) == []
    answers = iter([[one, two], [one], [one, two], [one], [two]])
    with pytest.raises(worker.Impossible):
        worker._settle([one], lambda known: next(answers))


# --- the packages after the update --------------------------------------------


@pytest.mark.parametrize(
    ("one", "other", "result"),
    [
        ("1.0-1", "1.0-1", 0),
        ("1.10-1", "1.9-1", 1),
        ("1.0-1.el9_9", "1.0-1.el9_10", -1),
        ("1.0~rc1-1", "1.0-1", -1),
        ("1.0^git1-1", "1.0-1", 1),
        ("1.0^git1-1", "1.0.1-1", -1),
        ("1.0.a-1", "1.0.1-1", -1),
        ("007-1", "7-1", 0),
        ("2-1", "1-9", 1),
        ("", "1-1", -1),
    ],
)
def test_comparing_rpm_versions(one, other, result):
    assert packages.compare_rpm(one, other) == result
    assert packages.compare_rpm(other, one) == -result


def test_debian_after_the_update():
    kernel = "linux-image-6.12.130+deb13-amd64"
    changes = [
        upgrade("libssl3", "3.5.1-1", "3.5.1-2", "amd64", source="openssl"),
        upgrade(kernel, "", "6.12.130-1", "amd64", "install", "linux-signed-amd64 (6.12.130+1)"),
        upgrade("openssl", "3.5.1-1", "", "amd64", "remove"),
    ]
    before = parse_document(host("debian", "13", "6.12.122+deb13-amd64"), host="a")
    stored = listed("dpkg-status", DEBIAN)
    after, packages = forecast.after(before, stored, changes)
    assert forecast._installed(packages) == {
        ("linux-image-6.12.122+deb13-amd64", "amd64"): {"6.12.122-1"},
        ("libssl3", "amd64"): {"3.5.1-2"},
        (kernel, "amd64"): {"6.12.130-1"},
    }
    assert after.reboot.newest_installed_kernel == "6.12.130+deb13-amd64"
    assert before.reboot.newest_installed_kernel == "6.12.122+deb13-amd64", "a copy"
    assert forecast.outdated(stored, changes) == []
    assert forecast.outdated(stored, [upgrade("libssl3", "3.5.0-1", "4", "amd64")]) == ["libssl3"]


def test_rpm_after_the_update():
    text = ALMA + "nodejs|1|20.1|1.el9|x86_64|nodejs-20.1-1.el9.src.rpm|nodejs:20:9:x|AlmaLinux\n"
    changes = [
        upgrade("nodejs", "1:20.1-1.el9", "1:20.2-1.el9", source="nodejs-20.2-1.el9.src.rpm"),
        upgrade("kernel-core", "", "0:5.14.0-3.el9", action="install"),
        upgrade("kernel-core", f"0:{OLD}", "", action="remove"),
    ]
    snapshot = parse_document(host("almalinux", "9.9", f"{NEW}.x86_64"), host="a")
    after, packages = forecast.after(snapshot, listed("rpm-list", text), changes)
    found = forecast._installed(packages)
    assert found["kernel-core", "x86_64"] == {f"0:{NEW}", "0:5.14.0-3.el9"}
    assert found["nodejs", "x86_64"] == {"1:20.2-1.el9"}
    assert "nodejs-20.2-1.el9.src.rpm|nodejs:20:9:x" in forecast.package_text(packages)
    assert after.reboot.newest_installed_kernel == "5.14.0-3.el9.x86_64"


# --- vulnerabilities ----------------------------------------------------------


def finding(cve, package="openssl", **more):
    return Finding(id=cve, package=package, installed="1", packages=[package], **more)


def test_every_vulnerability_ends_up_somewhere():
    before = [
        finding("CVE-1", fixed="2"),
        finding("CVE-1", fixed="2", installed_more="x"),
        finding("CVE-2"),
        finding("CVE-3", hint_from="Red Hat"),
        finding("CVE-4", "curl", fixed="2"),
        finding("CVE-5", "bash", fixed="2"),
        finding("CVE-6", "kernel", fixed="2"),
        finding("CVE-7", "vim", fixed="2"),
        finding("CVE-9", "openssl", fixed="esm"),
    ]
    after = [entry for entry in before if entry.id != "CVE-1"]
    after[4] = before[6].model_copy(update={"needs_reboot": True})
    image = finding("CVE-8", image="web:1", fixed="2")
    openssl = upgrade("openssl", "1", "2")
    result = make(openssl, held=["cur*"], skipped=[{"name": "vim", "reason": "phased"}])
    plan.sort(result, before, after, [image], feeds.Feeds(exploited=frozenset({"CVE-1"})))
    assert [(cve.id, cve.exploited) for cve in result.fixed] == [("CVE-1", True)]
    assert [cve.id for cve in result.after_reboot] == ["CVE-6"]
    assert {cve.id: cve.reason for cve in result.remaining} == {
        "CVE-2": "no_update",
        "CVE-3": "hint",
        "CVE-4": "held",
        "CVE-5": "not_planned",
        "CVE-7": "not_planned",
        "CVE-8": "image",
        "CVE-9": "not_offered",
    }
    assert result.compared


def test_a_sibling_left_out_is_not_called_unavailable():
    cve = finding("CVE-1", "dbus", fixed="2")
    cve.packages = ["dbus", "dbus-libs"]
    result = make(upgrade("dbus", "1", "2"), scope="packages", names=["dbus"])
    plan.sort(result, [cve], [cve], [], feeds.Feeds())
    assert result.remaining[0].reason == "not_planned"


def test_fedora_advisories_and_the_kernel():
    advisories = [
        {"id": "F-1", "cves": ["CVE-1"], "packages": ["bash-5.3-2.fc44.x86_64"]},
        {"id": "F-2", "cves": ["CVE-2"], "packages": ["kernel-core-7.1-1.fc44.x86_64"]},
        {"id": "F-3", "cves": ["CVE-3"], "packages": ["bash-5.3-9.fc44.x86_64"]},
    ]
    text = (
        "bash|0|5.3|1.fc44|x86_64|bash-5.3-1.fc44.src.rpm|(none)|F\n"
        "kernel-core|0|7.0|1.fc44|x86_64|kernel-7.0-1.fc44.src.rpm|(none)|F\n"
    )
    stored = listed("rpm-list", text, advisories=advisories)
    changes = [
        upgrade("bash", "0:5.3-1.fc44", "0:5.3-3.fc44"),
        upgrade("kernel-core", "", "0:7.1-2.fc44", action="install"),
    ]
    snapshot = parse_document(host("fedora", "44", "7.0-1.fc44.x86_64"), host="a")
    before, _ = plan.match.packages_of(snapshot, stored, None)
    after, _ = plan.match.packages_of(*forecast.after(snapshot, stored, changes), None)
    result = make(*changes, manager="dnf", scope="all")
    plan.sort(result, before, after, [], feeds.Feeds())
    assert [cve.id for cve in result.fixed] == ["CVE-1"]
    assert [cve.id for cve in result.after_reboot] == ["CVE-2"]
    assert [cve.id for cve in result.remaining] == ["CVE-3"]
    # Once it is installed, dnf still reports it until the reboot.
    snapshot.reboot.newest_installed_kernel = "7.1-2.fc44.x86_64"
    before, _ = plan.match.packages_of(snapshot, stored, None)
    assert [entry.id for entry in before if entry.needs_reboot] == ["CVE-2"]


# --- the whole way ------------------------------------------------------------


@pytest.fixture
def ready(workspace, tmp_path, monkeypatch):
    """A server with a stored state, and an answer of the worker that can be changed."""
    answer = {
        "state": "planned",
        "refresh_problem": "",
        "changes": [upgrade("libssl3", "3.5.1-1", "3.5.1-2", "amd64").model_dump()],
        "skipped": [],
        "held": [],
    }
    asked = []

    def ask(workspace, name, request, credentials, **_):
        asked.append(request)
        return answer

    monkeypatch.setattr(jobs, "_ask", ask)
    fake = Trivy([hit("CVE-1", "libssl3", "3.5.1-1", "3.5.1-2")])
    fake.database_at = lambda: fake.date
    monkeypatch.setattr(plan, "Trivy", lambda *_: fake)
    with Database(tmp_path / "test.sqlite") as database:
        block = {"packages": {"status": "ok", "data": {"manager": "apt"}}}
        document = host("debian", "13", "6.12.122+deb13-amd64", **block)
        database.add_snapshot("a", HOST, NOW, document)
        database.add_snapshot("a", PACKAGES, NOW, listed("dpkg-status", DEBIAN))

        def create(scope="security", **more):
            return plan.create(workspace, database, "a", scope, cache=tmp_path, **more)

        yield database, answer, asked, fake, create


def test_a_plan_is_saved(ready):
    database, _, asked, _, create = ready
    result = create("packages", names=["libssl3"])
    assert asked[0]["command"] == "plan" and asked[0]["names"] == ["libssl3"]
    assert result.executable and result.compared
    assert plan.load(database, result.id) == result and plan.load(database, "x") is None
    worker.check(result.approved())
    database.purge(30, now=NOW + dt.timedelta(days=31))
    assert plan.load(database, result.id) is None


def test_problems_are_named_and_saved(ready):
    database, answer, _, _, create = ready
    answer.update(changes=[], problem="unmet dependencies", refresh_problem="no connection")
    result = create()
    assert not result.executable and result.problem == "unmet dependencies"
    assert result.refresh_problem == "no connection" and plan.load(database, result.id) == result
    with pytest.raises(ValueError):
        result.approved()
    answer.clear()
    answer.update(state="unreachable", reason="timeout")
    assert create().problem == "unreachable: timeout"


def test_an_unknown_effect_is_a_gap_and_not_zero(ready):
    database, answer, _, fake, create = ready
    fake.database_at = lambda: None
    result = create()
    assert not result.compared and "vulnerability data" in str(result.gaps[0])
    assert result.executable, "the packages are known all the same"
    fake.database_at = lambda: fake.date
    answer["changes"][0]["old"] = "3.5.0-1"
    assert "older than these packages: libssl3" in str(create().gaps[0])


def test_container_images_stay(ready):
    database, _, _, _, create = ready
    stored = {"findings": [finding("CVE-9", image="web:1", fixed="2").model_dump()]}
    database.add_snapshot("a", CVES, NOW, stored)
    (cve,) = [cve for cve in create().remaining if cve.reason == "image"]
    assert cve.package == "web:1"


def test_servers_without_a_plan(ready, workspace, tmp_path):
    database = ready[0]
    for name, manager in (("b", ""), ("c", "yum")):
        if manager:
            block = {"packages": {"status": "ok", "data": {"manager": manager}}}
            database.add_snapshot(name, HOST, NOW, host("centos", "7", **block))
        with pytest.raises(ChangeError):
            plan.create(workspace, database, name, "all", cache=tmp_path)
    assert ready[2] == [], "nobody was asked"


def test_a_new_server_without_package_data(ready, workspace, tmp_path):
    database = ready[0]
    block = {"packages": {"status": "failed", "reason": "no cache"}}
    database.add_snapshot("n", HOST, NOW, host("debian", "13", **block))
    database.add_snapshot("n", PACKAGES, NOW, listed("dpkg-status", DEBIAN))
    assert plan.create(workspace, database, "n", "all", cache=tmp_path).manager == "apt"


def test_fedora_without_advisories_is_unknown(ready):
    database, _, _, fake, create = ready
    fake.database_at = lambda: None
    text = "libssl3|0|3.5.1|1|amd64|openssl-3.5.1-1.src.rpm|(none)|F\n"
    for advisories, compared in ((None, False), ([], True)):
        packages = listed("rpm-list", text, advisories=advisories)
        database.add_snapshot("a", PACKAGES, dt.datetime.now(dt.UTC), packages)
        document = host("fedora", "44", packages={"status": "ok", "data": {"manager": "dnf"}})
        database.add_snapshot("a", HOST, dt.datetime.now(dt.UTC), document)
        assert create().compared is compared
