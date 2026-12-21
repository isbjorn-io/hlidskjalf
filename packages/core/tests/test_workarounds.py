# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811
"""Blocking kernel modules, from the list to the removal after the fixed kernel runs."""

import datetime as dt
import json
import os

import pytest
from hlidskjalf_core.change import (
    followup,
    jobs,
    observe,
    policies,
    preflight,
    protocol,
    rollout,
    workarounds,
    worker,
)
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import MODULE_CHECKS, Cve, ModuleBlock, Plan, Result
from hlidskjalf_core.collect import probe, service
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.cve import workarounds as marks
from hlidskjalf_core.cve.models import Finding, Report
from hlidskjalf_core.cve.service import CVES
from hlidskjalf_core.errors import ChangeError, WorkspaceError
from test_change import approved, cleared, database, direct, make_plan, server
from test_cve import host
from test_followup import installed, look, snapshot
from test_preflight import NOW, answer
from test_preflight import server as good
from test_rollout import carry_out, servers

__all__ = ["database", "direct", "server", "servers"]  # fixtures

CVE = "CVE-2026-145930"
FINDING = Finding(id=CVE, package="kernel", installed="1", severity="HIGH")
RELEASE = os.uname().release


def module_plan(action="block", name="tls", number="d", **more):
    values = {
        "manager": "apt",
        "scope": "packages",
        "modules": [ModuleBlock(name=name, cves=[CVE])],
    }
    created = dt.datetime.now(dt.UTC)
    return Plan(id=number * 32, host="a", created_at=created, action=action, **(values | more))


def cleared_modules(given):
    template = cleared(given).checks[0]
    return cleared(given, checks=[template.model_copy(update={"name": n}) for n in MODULE_CHECKS])


# --- on the server ------------------------------------------------------------


@pytest.fixture
def modules(server, direct, monkeypatch):
    """A server with modules. The files are real, modprobe and rmmod read and change them."""
    fake = direct
    for folder in ("modprobe.d", f"kernels/{RELEASE}", "sys/devices/pci/net", "sys/block"):
        (fake / folder).mkdir(parents=True)
    kernel = fake / "kernels" / RELEASE
    (kernel / "modules.dep").write_text("kernel/net/tls/tls.ko.xz:\nkernel/x/some-net.ko:\n")
    (kernel / "modules.builtin").write_text("kernel/fs/ext4/ext4.ko\n")
    (fake / "loaded").write_text("tls 155648 0 - Live 0x0\nsome_net 1 0 - Live 0x0\n")
    # A network card with its driver, as /sys shows it.
    (fake / "sys/module/some_net").mkdir(parents=True)
    (fake / "sys/devices/pci/driver").mkdir()
    (fake / "sys/devices/pci/driver/module").symlink_to(fake / "sys/module/some_net")
    (fake / "sys/class/net/eth0").mkdir(parents=True)
    (fake / "sys/class/net/eth0/device").symlink_to(fake / "sys/devices/pci")
    (fake / "sys/class/net/eth0/uevent").write_text("INTERFACE=eth0\n")
    programs = {
        "modprobe": "cat $FAKE/modprobe.d/*.conf 2>/dev/null",
        "rmmod": """grep -q "^$1 [0-9]* 0 " $FAKE/loaded || { echo "Module $1 is in use"; exit 1; }
sed -i "/^$1 /d" $FAKE/loaded""",
        "systemd-detect-virt": "cat $FAKE/container 2>/dev/null || echo none",
    }
    for name, script in programs.items():
        file = fake.parent / "bin" / name
        file.write_text(f"#!/bin/sh\nFAKE={fake}\n{script}\n")
        file.chmod(0o755)
    source = jobs._source()
    for name, old, new in (
        ("MODPROBE", "/etc/modprobe.d", "modprobe.d"),
        ("KERNELS", "/lib/modules", "kernels"),
        ("LOADED", "/proc/modules", "loaded"),
        ("SYS", "/sys", "sys"),
    ):
        assert source.count(f'\n{name} = "{old}"\n') == 1
        source = source.replace(f'\n{name} = "{old}"\n', f'\n{name} = "{fake / new}"\n')
    monkeypatch.setattr(jobs, "_source", lambda: source)
    return fake


def carry(workspace, database, given):
    database.add_plan(given.id, "a", given.created_at, given.model_dump(mode="json"))
    checks = cleared_modules(given)
    name = rollout.approvals.approve(workspace, database, [checks]).id
    return jobs.run(workspace, database, name, "a", checks, lambda _: None)


def offers(workspace, database):
    return workarounds.offers(workspace, workarounds._stored(database, "a")[2])


def test_blocking_and_unblocking(workspace, database, modules):
    status = carry(workspace, database, module_plan())
    assert status.state == "done", status
    file = modules / "modprobe.d/hlidskjalf-tls.conf"
    assert f"because of {CVE}." in file.read_text() and "$ rmmod tls" in status.output
    assert file.read_text().endswith("install tls /bin/false\n") and file.stat().st_mode & 0o004
    assert "tls" not in (modules / "loaded").read_text()
    assert database.blocks("a") == {"tls": [CVE]} and database.blocks("b") == {}

    status = carry(workspace, database, module_plan("unblock", number="e"))
    assert status.state == "done" and not file.exists() and database.blocks("a") == {}


def test_a_module_in_use_stays_until_a_restart(workspace, database, modules):
    (modules / "loaded").write_text("tls 155648 2 - Live 0x0\n")
    status = carry(workspace, database, module_plan())
    assert status.state == "done" and "in use" in status.output
    assert (modules / "modprobe.d/hlidskjalf-tls.conf").exists()


@pytest.mark.parametrize(
    ("name", "prepare", "reason"),
    [
        ("ext4", {}, "built into the kernel"),
        ("some_net", {}, "the server needs it"),
        ("tls", {"loaded": "tls 1 1 bonding, Live 0x0\n"}, "other modules need it: bonding"),
        ("tls", {"container": "lxc"}, "host of this container"),
    ],
)
def test_what_must_not_be_blocked(workspace, database, modules, name, prepare, reason):
    for file, text in prepare.items():
        (modules / file).write_text(text)
    status = carry(workspace, database, module_plan(name=name))
    assert status.state == "outdated" and reason in status.reason
    assert list((modules / "modprobe.d").iterdir()) == [] and database.blocks("a") == {}


def test_another_file_can_make_the_block_useless(workspace, database, modules):
    other = modules / "modprobe.d/admin.conf"
    other.write_text("install tls /sbin/modprobe --ignore-install tls\n")
    status = carry(workspace, database, module_plan())
    assert status.state == "failed" and "another file" in status.reason
    assert list((modules / "modprobe.d").iterdir()) == [other], "nothing is left behind"


def test_only_own_files_are_removed(workspace, database, modules):
    other = modules / "modprobe.d/disable-ktls.conf"
    other.write_text("install tls /bin/false\n")
    assert carry(workspace, database, module_plan("unblock")).state == "done"
    assert other.exists()


@pytest.mark.parametrize(
    "wrong",
    [
        {"modules": []},
        {"modules": [{"name": "../x", "cves": []}]},
        {"modules": [{"name": "tls\ninstall ext4 /bin/false", "cves": []}]},
        {"modules": [{"name": "tls", "cves": ["CVE-1\ninstall ext4 /bin/false"]}]},
        {"modules": [{"name": "tls", "cves": None}]},
    ],
)
def test_the_worker_refuses_anything_unusual(wrong):
    for action in ("block", "unblock"):
        with pytest.raises(worker.Refused):
            worker.check({"action": action, **wrong})


def test_the_worker_describes_a_module(workspace, modules):
    request = {"command": "check", "manager": "apt", "modules": ["tls", "some_net", "gone"]}
    found = jobs._ask(workspace, "a", request, None)["modules"]
    fine = {"builtin": False, "exists": True, "loaded": True, "used": 0, "holders": []}
    fine |= {"needed": False, "blocked": False, "own": False, "container": False}
    assert found["tls"] == fine and found["some_net"] == fine | {"needed": True}
    assert found["gone"] == fine | {"exists": False, "loaded": False}
    assert jobs._ask(workspace, "a", request | {"modules": ["a b"]}, None)["state"] == "invalid"


# --- the regular query ----------------------------------------------------------


class NoContainer:
    runner = type("R", (), {"run": lambda *_, **__: probe.Result(1, "none\n", "")})()


def test_the_probe_finds_blocks_of_anybody(tmp_path, monkeypatch):
    etc, lib = tmp_path / "etc", tmp_path / "lib"
    etc.mkdir()
    lib.mkdir()
    monkeypatch.setattr(probe, "MODPROBE_FOLDERS", (str(etc), str(tmp_path / "no"), str(lib)))
    monkeypatch.setattr(probe, "LOADED_MODULES", str(tmp_path / "loaded"))
    (tmp_path / "loaded").write_text("tls 1 0 - Live 0x0\n")
    (etc / "hlidskjalf-tls.conf").write_text(f"# because of {CVE}.\ninstall tls /bin/false\n")
    (etc / "a.conf").write_text("install some-fs /bin/true\nblacklist b\n")
    (etc / "b.conf").write_text("install c /bin/false\ninstall d /sbin/modprobe -i d\n")
    (etc / "note.txt").write_text("install e /bin/false\n")
    (lib / "b.conf").write_text("install f /bin/false\n")
    (lib / "c.conf").write_text("install c \\\n  /sbin/modprobe -i c\n")
    result = probe.probe_modules(NoContainer)
    found = {entry.pop("name"): entry for entry in result["data"]["blocked"]["items"]}
    own = {"file": str(etc / "hlidskjalf-tls.conf"), "own": True, "loaded": True, "cves": [CVE]}
    assert list(found) == ["tls", "some_fs"] and found["tls"] == own
    assert result["status"] == "ok" and not found["some_fs"]["own"]


def test_the_probe_says_what_it_could_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "MODPROBE_FOLDERS", (str(tmp_path),))
    (tmp_path / "a.conf").mkdir()
    assert probe.probe_modules(NoContainer)["status"] == "degraded"
    monkeypatch.setattr(probe, "LOADED_MODULES", str(tmp_path / "gone"))
    assert probe.probe_modules(NoContainer)["status"] == "failed"


# --- vulnerabilities ------------------------------------------------------------


def blocked(**more):
    entry = {"name": "tls", "file": "/etc/modprobe.d/x.conf", "own": True, "cves": [CVE]} | more
    return {"status": "ok", "data": {"blocked": {"total": 1, "items": [entry]}}}


def document(**blocks):
    return host("debian", "13", **blocks)


def parsed(**blocks):
    return parse_document(document(**blocks), host="a")


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({}, "tls"),
        # Made by hand, without naming the vulnerability. The list knows it.
        ({"own": False, "cves": []}, "tls"),
        ({"loaded": True}, ""),
        ({"name": "other", "cves": []}, ""),
    ],
)
def test_marking(entry, expected):
    findings = [FINDING.model_copy(), FINDING.model_copy(update={"image": "nginx"})]
    other = FINDING.model_copy(update={"id": "CVE-2026-1"})
    marks.mark([*findings, other], parsed(modules=blocked(**entry)))
    assert [f.workaround for f in [*findings, other]] == [expected, expected, ""]
    assert Report(findings=findings).ids["mitigated"] == ({CVE} if expected else set())


def test_the_list_has_sources():
    for entry in marks.KNOWN:
        assert entry.source.startswith("https://") and entry.cve.startswith("CVE-")


# --- plans ----------------------------------------------------------------------


def store(database, *findings, **blocks):
    now = dt.datetime.now(dt.UTC)
    database.add_snapshot("a", service.HOST, now, document(**blocks))
    database.add_snapshot("a", service.PACKAGES, now, installed(curl="1"))
    found = Report(findings=findings, database_at=now)
    database.replace_snapshot("a", CVES, now, found.model_dump(mode="json"))


def test_a_plan_for_a_block(workspace, database):
    store(database, FINDING)
    assert offers(workspace, database) == {"tls": [CVE]}
    given = workarounds.block(workspace, database, "a", "tls")
    assert plans.load(database, given.id) == given and given.executable
    assert given.approved() == {"action": "block", "modules": [{"name": "tls", "cves": [CVE]}]}
    assert [cve.id for cve in given.remaining] == [CVE] and "NFS" in str(
        given.modules[0].effects[0]
    )
    with pytest.raises(ChangeError, match="no known workaround"):
        workarounds.block(workspace, database, "a", "ext4")
    with pytest.raises(ChangeError, match="no data"):
        workarounds.block(workspace, database, "b", "tls")


def test_own_entries_of_the_workspace(workspace, database):
    store(database, FINDING.model_copy(update={"id": "CVE-2026-1000"}))
    file = workspace.root / policies.POLICIES_FILE
    entry = {"cve": "CVE-2026-1000", "module": "foo_bar", "source": "https://example.org"}
    file.write_text(json.dumps({"version": 1, "module_workarounds": [entry]}))
    assert offers(workspace, database) == {"foo_bar": ["CVE-2026-1000"]}
    assert workarounds.block(workspace, database, "a", "foo_bar").executable
    for wrong in ({"module": "a/b"}, {"cve": "x"}, {"module": "foo-bar"}):
        file.write_text(json.dumps({"version": 1, "module_workarounds": [entry | wrong]}))
        with pytest.raises(WorkspaceError):
            workarounds.known(workspace)


def test_only_own_blocks_can_be_undone(workspace, database):
    store(database, modules=blocked(own=False))
    with pytest.raises(ChangeError, match="did not block"):
        workarounds.unblock(database, "a", "tls")
    store(database, FINDING, modules=blocked())
    given = workarounds.unblock(database, "a", "tls")
    assert given.approved()["action"] == "unblock" and [c.id for c in given.remaining] == [CVE]


@pytest.mark.parametrize(
    ("later", "stays", "entry", "count"),
    [
        ([CVE], [], {}, 1),
        ([], [CVE], {}, 0),
        ([CVE], [CVE], {}, 0),
        ([CVE], [], {"own": False}, 0),
        ([CVE], [], {"cves": [CVE, "CVE-2026-1"]}, 0),
        ([], [], {}, 0),
    ],
)
def test_an_update_undoes_what_its_kernel_fixes(later, stays, entry, count):
    lists = {
        key: [Cve(id=name, package="kernel") for name in names]
        for key, names in (("after_reboot", later), ("remaining", stays))
    }
    given = make_plan(compared=True, **lists)
    assert len(plans.removable(given, parsed(modules=blocked(**entry)))) == count
    given.compared = False
    assert plans.removable(given, parsed(modules=blocked(**entry))) == []


# --- before and afterwards ------------------------------------------------------

FREE = {"builtin": False, "exists": True, "loaded": True, "used": 0, "holders": []}
FREE |= {"needed": False, "blocked": False, "own": False, "container": False}
OWN = {"blocked": True, "own": True, "loaded": False}


@pytest.mark.parametrize(
    ("given", "found", "result", "text"),
    [
        (module_plan(), {}, "passed", "right away"),
        (module_plan(), {"builtin": True}, "blocked", "built into"),
        (module_plan(), {"holders": ["bonding"], "used": 1}, "blocked", "bonding"),
        (module_plan(), {"needed": True}, "blocked", "disks"),
        (module_plan(), {"container": True}, "blocked", "container"),
        (module_plan(), {"used": 2}, "warning", "after a restart"),
        (module_plan(), {"exists": False}, "warning", "no module tls"),
        (module_plan(), {"blocked": True}, "warning", "another file"),
        (module_plan("unblock", compared=True), OWN, "passed", "not vulnerable"),
        (module_plan("unblock"), OWN, "unknown", "unknown whether"),
        (module_plan("unblock"), {}, "blocked", "no block"),
        (
            module_plan("unblock", remaining=[Cve(id=CVE, package="kernel")]),
            OWN,
            "warning",
            f"vulnerable again: {CVE}",
        ),
    ],
)
def test_before_a_block(workspace, given, found, result, text):
    asked = answer(modules={"tls": FREE | found})
    checked = preflight.judge(workspace, given, asked, good(), policies.HostPolicies(), NOW)
    assert list(dict.fromkeys(c.name for c in checked.checks)) == list(MODULE_CHECKS)
    check, *_ = [check for check in checked.checks if check.name == "module"]
    assert check.result == result and text in str(check.text)
    assert checked.allows(given, NOW) == (result != "blocked")


@pytest.mark.parametrize(
    ("action", "found", "rebooted", "result", "passed"),
    [
        ("block", OWN, False, "passed", True),
        ("block", OWN | {"loaded": True}, False, "warning", True),
        ("block", OWN | {"loaded": True}, True, "failed", False),
        ("block", {}, False, "failed", False),
        ("unblock", {}, False, "passed", True),
        ("unblock", {"blocked": True}, False, "warning", True),
        ("unblock", OWN, False, "failed", False),
    ],
)
def test_after_a_block(workspace, action, found, rebooted, result, passed):
    asked, given = answer(modules={"tls": FREE | found}), module_plan(action)
    after = followup.judge(
        workspace, given, look(), look(), asked, snapshot(), installed(a="1"), NOW, rebooted
    )
    (check,) = [check for check in after.checks if check.name == "workaround"]
    assert check.result == result and after.passed == passed


def test_the_questions_name_the_modules(workspace, database, monkeypatch):
    asked = []

    def ask(*_, modules=(), **__):
        asked.append(list(modules))
        return answer(modules={"tls": FREE | OWN}), snapshot()

    monkeypatch.setattr(observe, "ask", ask)
    monkeypatch.setattr(followup, "FIRST_SECONDS", 0)
    assert preflight.check(workspace, database, module_plan()).host == "a"
    store(database)
    before = observe.look(workspace, answer(), snapshot(), NOW)
    assert followup.check(workspace, database, module_plan(), before).passed
    assert asked == [["tls"], ["tls"]]


# --- together with an update ------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "expected", "text"),
    [
        ([], True, ""),
        ([Cve(id=CVE, package="kernel")], False, "still vulnerable"),
        (None, False, "unknown"),
    ],
)
def test_the_block_goes_when_the_fixed_kernel_runs(
    workspace, database, servers, modules, monkeypatch, tmp_path, current, expected, text
):
    file = modules / "modprobe.d/hlidskjalf-tls.conf"
    file.write_text("install tls /bin/false\n")
    given = make_plan(unblock=[ModuleBlock(name="tls", cves=[CVE])])
    store(database, modules=blocked())
    answers = None if current is None else make_plan(compared=True, remaining=current)
    monkeypatch.setattr(followup, "compare", lambda *_: answers)
    monkeypatch.setattr(rollout, "_reboot", lambda *_: None)
    name, seen = approved(workspace, database, given, reboots=["a"]), []
    end = carry_out(workspace, database, name, seen, cache=tmp_path)
    assert end.state == "done", "the server is fine either way"
    assert seen[-1].phase == "unblocking" and file.exists() != expected
    (server,) = protocol.record(database, name).servers
    assert server.unblocked is expected and text in str(server.unblock_reason or "")


def test_without_a_restart_the_block_stays(workspace, database, servers, modules, tmp_path):
    file = modules / "modprobe.d/hlidskjalf-tls.conf"
    file.write_text("install tls /bin/false\n")
    given = make_plan(unblock=[ModuleBlock(name="tls", cves=[CVE])])
    name = approved(workspace, database, given)
    assert carry_out(workspace, database, name, cache=tmp_path).state == "done"
    (server,) = protocol.record(database, name).servers
    assert file.exists() and server.unblocked is None


def test_an_update_ends_what_the_app_expects(database):
    now = dt.datetime.now(dt.UTC)
    job = {"action": "block", "modules": [{"name": "tls", "cves": [CVE]}]}
    database.add_job("1" * 32, "a", now, job, "x")
    assert database.blocks("a") == {}, "not finished"
    database.finish_job("1" * 32, now, {"state": "done"})
    assert database.blocks("a") == {"tls": [CVE]}
    entry = {"done": False, "modules": job["modules"], "reason": None}
    database.add_entry("y", "unblock", "a", now + dt.timedelta(1), entry)
    assert database.blocks("a") == {"tls": [CVE]}
    database.add_entry("z", "unblock", "a", now + dt.timedelta(2), entry | {"done": True})
    assert database.blocks("a") == {}
    assert Result.PASSED == "passed"
