# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import json
import subprocess
import sys

import pytest
from hlidskjalf_core.change import approval, jobs, observe, plan, policies, preflight, worker
from hlidskjalf_core.change.models import CHECKS, Change, Plan, Result, Skipped
from hlidskjalf_core.change.policies import HostPolicies
from hlidskjalf_core.collect import runner
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.errors import ChangeError, WorkspaceError
from hlidskjalf_core.storage import Database
from test_cve import host

NOW = dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.UTC)
GIB = 1024**3
OK = {"status": "ok", "data": {}}


def make(*names, **more):
    changes = [Change(action="upgrade", name=n, arch="all", old="1", new="2") for n in names]
    values = {"manager": "apt", "scope": "all", "changes": changes or [], "compared": True}
    values |= {"download": GIB, "extra": GIB}
    return Plan(id="0" * 32, host="a", created_at=NOW, **(values | more))


def disk(device="/dev/a", free=20 * GIB, inodes=10**6, readonly=False):
    return {"device": device, "free": free, "inodes": inodes, "readonly": readonly}


def answer(**more):
    space = dict.fromkeys(("/", "/usr", "/var", "/boot"), disk())
    values = {"state": "checked", "systemd": True, "jobs": [], "busy": [], "space": space}
    running = {"boot": "b1", "system": "running", "units": {"a.service": {}}, "config_files": {}}
    values["running"], values["modules"] = running, {}
    return values | {"broken": "", "conflicts": "", "unchecked": ""} | more


def server(**blocks):
    stamp = (NOW - dt.timedelta(hours=2)).isoformat()
    backup = {"timers": [{"name": "restic.timer", "active": True, "last_run_at": stamp}]}
    values = {
        "services": {"status": "ok", "data": {"system_state": "running", "total_units": 9}},
        "backup": {"status": "ok", "data": backup},
        "update_automation": {"status": "ok", "data": {"enabled": False}},
    }
    return State("a", NOW, parse_document(host("debian", "13", **(values | blocks)), host="a"))


def judge(workspace, *, given=None, asked=None, state=..., rules=None):
    result = preflight.judge(
        workspace,
        given or make("curl"),
        asked or answer(),
        server() if state is ... else state,
        rules or HostPolicies(),
        NOW,
    )
    assert list(dict.fromkeys(check.name for check in result.checks)) == list(CHECKS)
    return result


def of(result, name):
    """The worst result of one check, and all its texts."""
    found = [check for check in result.checks if check.name == name]
    return found[0].result, " ".join(str(check.text) for check in found)


def rule(kind, **more):
    return kind(hosts=["all"], reason="weil", **more)


def block(status="ok", **data):
    return {"status": status, "reason": "kaputt", "data": data}


FAILED = {"items": [{"name": "x.service"}], "total": 1}
KERNEL = Change(action="install", name="linux-image-7", arch="amd64", new="7")
FULL = {"/": disk(), "/usr": disk(), "/var": disk("/dev/b", free=GIB // 2), "/boot": disk("/dev/c")}
SMALL_BOOT = {
    "/": disk(),
    "/usr": disk(),
    "/var": disk(),
    "/boot": disk("/dev/c", free=100 * 1024**2),
}
SHARED = dict.fromkeys(("/", "/usr", "/var", "/boot"), disk(free=GIB + GIB // 2))
CLOSED = policies.Window(hosts=["all"], reason="x", days=["sun"], start="02:00", end="04:00")
OPEN = policies.Window(hosts=["all"], reason="x", start="00:00", end="00:00")
ENDED = rule(policies.Lock, until=dt.date(2026, 1, 1))
UNREADABLE = WorkspaceError("{path} is invalid: {reason}", path="policies.yaml", reason="x")

# Not every check can end in all four ways: a server that does not answer is
# never just a warning, and an old backup never blocks an update.
CASES = [
    ("reachable", "blocked", {"asked": {"state": "unreachable", "reason": "timeout"}}, "timeout"),
    ("rights", "blocked", {"asked": {"state": "denied", "reason": "sudo"}}, "sudo"),
    ("rights", "blocked", {"asked": {"state": "locked"}}, "another request"),
    ("rights", "blocked", {"asked": {"state": "unsupported", "reason": "Python"}}, "Python"),
    ("rights", "blocked", {"asked": answer(systemd=False)}, "systemd"),
    ("rights", "unknown", {"asked": {"state": "unreachable"}}, ""),
    ("plan", "blocked", {"given": make("a", problem="unmet")}, "unmet"),
    ("plan", "blocked", {"given": make()}, "no changes"),
    (
        "plan",
        "warning",
        {"given": make(changes=[Change(action="remove", name="old", arch="all", old="1")])},
        "old",
    ),
    ("plan", "unknown", {"given": make("a", compared=False)}, "unknown"),
    ("lock", "blocked", {"rules": HostPolicies(locks=(rule(policies.Lock),))}, "weil"),
    (
        "lock",
        "blocked",
        {"rules": HostPolicies(locks=(rule(policies.Lock, until=dt.date(2027, 1, 1)),))},
        "2027-01-01",
    ),
    ("lock", "blocked", {"rules": UNREADABLE}, "invalid"),
    ("lock", "warning", {"rules": HostPolicies(ended=(ENDED,))}, "2026-01-01"),
    ("lock", "warning", {"rules": HostPolicies(unknown=("wbe1",))}, "wbe1"),
    ("window", "blocked", {"rules": HostPolicies(windows=(CLOSED,))}, "sun 02:00–04:00"),
    ("window", "passed", {"rules": HostPolicies(windows=(CLOSED, OPEN))}, "open"),
    ("window", "unknown", {"rules": UNREADABLE}, ""),
    (
        "held",
        "blocked",
        {"rules": HostPolicies(holds=(rule(policies.Hold, packages=["cu*"]),))},
        "curl is held: weil",
    ),
    (
        "held",
        "warning",
        {"given": make("a", skipped=[Skipped(name="vim", reason="excluded")])},
        "vim",
    ),
    ("held", "warning", {"given": make("a", held=["dpkg"])}, "server itself: dpkg"),
    ("held", "unknown", {"rules": UNREADABLE}, ""),
    ("package_data", "unknown", {"given": make("a", refresh_problem="no route")}, "no route"),
    ("busy", "blocked", {"asked": answer(busy=["/var/lib/dpkg/lock"])}, "dpkg/lock"),
    ("busy", "blocked", {"asked": answer(jobs=["1"])}, "Hlidskjalf"),
    ("busy", "unknown", {"asked": {"state": "denied"}}, ""),
    ("packages", "blocked", {"asked": answer(broken="half\n installed")}, "half installed"),
    ("packages", "warning", {"asked": answer(conflicts="a needs b")}, "a needs b"),
    ("packages", "unknown", {"asked": answer(unchecked="timeout")}, "timeout"),
    ("packages", "unknown", {"asked": answer(busy=["x"])}, "while"),
    ("space", "blocked", {"asked": answer(space=FULL)}, "/var has 512 MB left"),
    (
        "space",
        "blocked",
        {"asked": answer(space=SMALL_BOOT), "given": make(changes=[KERNEL])},
        "/boot has 100 MB left",
    ),
    ("space", "passed", {"asked": answer(space=SMALL_BOOT)}, "enough"),
    ("space", "blocked", {"asked": answer(space=SHARED)}, "needs 2048 MB"),
    ("space", "blocked", {"asked": answer(space={"/": disk(readonly=True)})}, "read-only"),
    ("space", "warning", {"asked": answer(space={"/": disk(free=2 * GIB + 1)})}, "tight"),
    ("space", "warning", {"asked": answer(space={"/": disk(inodes=5)})}, "5 files"),
    ("space", "passed", {"asked": answer(space={"/": disk(inodes=None)})}, "enough"),
    ("space", "unknown", {"asked": answer(space={"/": None})}, "unknown"),
    ("space", "unknown", {"given": make("a", extra=None)}, "unknown"),
    ("services", "blocked", {"state": server(services=block(system_state="stopping"))}, "stopping"),
    (
        "services",
        "warning",
        {"state": server(services=block(system_state="degraded", failed_units=FAILED))},
        "x.service",
    ),
    ("services", "unknown", {"state": server(services=block("failed"))}, "kaputt"),
    ("services", "unknown", {"state": None}, "did not answer"),
    (
        "backup",
        "warning",
        {"state": server(backup=block(paths=[{"path": "/b", "exists": False}]))},
        "/b is missing",
    ),
    ("services", "unknown", {"asked": answer(running=None)}, "nothing can be compared"),
    ("backup", "unknown", {"state": server(backup=block("unsupported"))}, "hlid_backup_paths"),
    (
        "automation",
        "warning",
        {"state": server(update_automation=block(enabled=True, mechanism="unattended-upgrades"))},
        "unattended-upgrades",
    ),
    ("automation", "unknown", {"state": server(update_automation=block("failed"))}, "kaputt"),
]


@pytest.mark.parametrize(("name", "result", "values", "text"), CASES)
def test_every_way_a_check_can_end(workspace, name, result, values, text):
    found = judge(workspace, **values)
    assert of(found, name)[0] == result and text in of(found, name)[1]
    assert found.allows(values.get("given") or make("curl"), NOW) is not bool(found.blocked)
    if result == "blocked":
        assert found.blocked


def test_a_server_in_order_passes_everything(workspace):
    found = judge(workspace)
    assert {check.result for check in found.checks} == {Result.PASSED}, found
    assert found.allows(make("curl"), NOW) and found.open == []


def test_all_checks_were_tried_with_problems():
    assert {name for name, result, *_ in CASES if result != "passed"} == set(CHECKS)


# --- policies.yaml ------------------------------------------------------------


@pytest.fixture
def write(workspace, monkeypatch):
    known = [
        policies.inventory.Host("web1", groups=("web",)),
        policies.inventory.Host("db1", groups=("db",)),
    ]
    monkeypatch.setattr(policies.inventory, "read_hosts", lambda _: known)

    def write(text):
        (workspace.root / "policies.yaml").write_text(text)
        return workspace

    return write


def test_rules_apply_to_servers_and_groups(write):
    workspace = write("""version: 1
locks:
  - {hosts: [db], reason: Migration, until: 2026-12-21}
  - {hosts: [web1], reason: old, until: 2026-12-20}
held_packages:
  - {hosts: [all], packages: ["postgresql*", docker-ce], reason: by hand}
maintenance_windows:
  - {hosts: [web, typo], days: [sat], start: 22:00, end: 04:00, reason: customers}
accepted_risks:
  - {hosts: [db1], cves: [CVE-1], reason: not reachable}
""")
    web = policies.for_host(workspace, "web1", NOW)
    db = policies.for_host(workspace, "db1", NOW)
    assert [lock.reason for lock in db.locks] == ["Migration"], "the last day still counts"
    assert web.locks == () and [r.reason for r in web.ended] == ["old"]
    assert web.held_packages() == ["docker-ce", "postgresql*"]
    assert db.held("postgresql-17").reason == "by hand" and db.held("nginx") is None
    assert len(web.windows) == 1 and db.windows == ()
    assert (db.accepted("CVE-1"), web.accepted("CVE-1")) == ("not reachable", "")
    assert web.unknown == db.unknown == ("typo",)


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\nlock: []",
        "version: 2",
        "locks: []",
        "- a",
        "version: 1\nlocks: [{hosts: [a]}]",
        "version: 1\nlocks: [{hosts: [], reason: x}]",
        "version: 1\nlocks: [{hosts: [a], reason: x, untill: 2026-01-01}]",
        "version: 1\nheld_packages: [{hosts: [a], reason: x, packages: ['--x']}]",
        "version: 1\nmaintenance_windows: [{hosts: [a], reason: x, start: '25:00', end: '01:00'}]",
        "version: 1\nlocks: [",
    ],
)
def test_a_mistake_is_never_ignored(write, text):
    with pytest.raises(WorkspaceError):
        policies.for_host(write(text), "web1")


def test_without_the_file_nothing_is_locked(workspace):
    assert policies.for_host(workspace, "a") == HostPolicies()


@pytest.mark.parametrize(
    ("moment", "inside"),
    [
        ("2026-12-19 21:59", False),
        ("2026-12-19 22:00", True),  # a Saturday
        ("2026-12-20 03:59", True),
        ("2026-12-20 04:00", False),
        ("2026-12-20 22:30", False),
        ("2026-12-19 03:00", False),
    ],
)
def test_a_window_past_midnight_belongs_to_its_first_day(moment, inside):
    window = policies.Window(hosts=["a"], reason="x", days=["sat"], start="22:00", end="04:00")
    assert window.contains(dt.datetime.fromisoformat(moment)) is inside
    daytime = policies.Window(hosts=["a"], reason="x", start="08:00", end="10:00")
    assert daytime.contains(dt.datetime(2026, 12, 21, 9)) and not daytime.contains(NOW)


# --- the whole way ------------------------------------------------------------


def test_a_locked_server_cannot_be_updated(workspace, tmp_path, monkeypatch):
    """From the file to the refused start, with everything else in order."""
    inventory = {"all": {"hosts": {"a": {"ansible_connection": "local"}}}}
    workspace.hosts_file.write_text(json.dumps(inventory))
    asked = []

    def ask(workspace, name, request, credentials, **_):
        asked.append(request["command"])
        return answer()

    def collect(workspace, hosts, on_result, **_):
        state = {"services": block(system_state="running")}
        on_result(runner.Result("a", host("debian", "13", **state)))

    monkeypatch.setattr(jobs, "_ask", ask)
    monkeypatch.setattr(observe.runner, "collect", collect)
    given = make("curl")
    with Database(tmp_path / "test.sqlite") as database:
        database.add_plan(given.id, "a", given.created_at, given.model_dump(mode="json"))
        free = preflight.check(workspace, database, given)
        assert free.allows(given, dt.datetime.now(dt.UTC))
        assert database.latest_snapshot("a", "host"), "the state before the update is kept"
        (workspace.root / "policies.yaml").write_text(
            "version: 1\nlocks: [{hosts: [a], reason: Abnahme}]\n"
        )
        locked = preflight.check(workspace, database, given)
        assert of(locked, "lock") == ("blocked", "The server is locked: Abnahme")
        with pytest.raises(ChangeError, match="not cleared"):
            approval.approve(workspace, database, [locked])
        name = approval.approve(workspace, database, [free]).id
        with pytest.raises(ChangeError, match="not cleared"):
            jobs.run(workspace, database, name, "a", locked, lambda _: None)
        assert asked == ["check", "check"] and database.open_jobs() == []


def test_plans_leave_out_what_policies_hold(monkeypatch):
    given = make("a", exclude=["openssl*"], scope="security")
    finding = plan.Finding(
        id="C", package="openssl", packages=["openssl"], installed="1", fixed="2"
    )
    plan.sort(given, [finding], [finding], [], plan.feeds.Feeds())
    assert given.remaining[0].reason == "held"
    assert given.question()["exclude"] == ["openssl*"]


# --- on the server ------------------------------------------------------------


def test_a_lock_of_another_process_is_seen(tmp_path):
    held, free = tmp_path / "held", tmp_path / "free"
    held.touch()
    free.touch()
    code = (
        "import fcntl, sys\nf = open(sys.argv[1], 'r+')\nfcntl.lockf(f, fcntl.LOCK_EX)\n"
        "print('ready', flush=True)\nsys.stdin.read()"
    )
    arguments = [sys.executable, "-c", code, str(held)]
    pipe = subprocess.PIPE
    with subprocess.Popen(arguments, stdin=pipe, stdout=pipe) as process:
        process.stdout.readline()
        paths = [str(held), str(free), str(tmp_path / "missing")]
        assert worker._locked(paths) == [str(held)]
        process.stdin.close()
    assert worker._locked(paths) == [] and not (tmp_path / "missing").exists()


def test_subvolumes_share_their_disk():
    mounts = """24 1 0:33 /root / rw - btrfs /dev/vda4 rw,subvolid=256
40 24 0:33 /var /var rw - btrfs /dev/vda4 rw,subvolid=257
41 24 253:3 / /boot rw - ext4 /dev/vda3 rw
42 24 0:44 / /var/lib/x rw - tmpfs tmpfs rw
43 24 0:50 / /usr rw - overlay overlay rw"""
    found = [worker._source_of(p, mounts) for p in ("/", "/var", "/boot", "/usr", "/bootx")]
    assert found == ["/dev/vda4", "/dev/vda4", "/dev/vda3", "0:50", "/dev/vda4"]


def test_space_is_measured(tmp_path):
    found = worker._space(str(tmp_path))
    assert found["free"] > 0 and found["readonly"] is False
    assert worker._space(str(tmp_path / "missing")) is None


@pytest.mark.parametrize(
    ("audit", "check", "broken"),
    [
        ((0, ""), (0, ""), ""),
        ((0, "in a mess"), (0, ""), "in a mess"),
        ((0, ""), (100, "E: x"), "E: x"),
    ],
)
def test_damaged_packages_of_apt(monkeypatch, audit, check, broken):
    monkeypatch.setattr(worker, "_output", lambda c, _: audit if c[0] == "dpkg" else check)
    monkeypatch.setattr(worker.glob, "glob", lambda _: [])
    assert worker._apt_broken() == {"broken": broken}
    monkeypatch.setattr(worker.glob, "glob", lambda _: ["0001"])
    assert worker._apt_broken()["broken"]


def test_damaged_packages_of_dnf(monkeypatch):
    monkeypatch.setattr(
        worker, "_output", lambda c, _: (1, "twice") if "--duplicates" in c else (0, "")
    )
    assert worker._dnf_broken() == {"broken": "twice", "conflicts": ""}


def test_a_running_installation_is_not_called_damaged(monkeypatch, tmp_path):
    monkeypatch.setattr(worker, "BASE", str(tmp_path / "base"))
    monkeypatch.setattr(worker, "_apt_busy", lambda: ["lock"])
    monkeypatch.setattr(worker, "_apt_broken", lambda: pytest.fail("asked"))
    found = worker.inspect({"manager": "apt"})
    assert (found["state"], found["busy"], found["broken"]) == ("checked", ["lock"], "")
