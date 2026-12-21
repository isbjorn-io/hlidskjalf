# SPDX-License-Identifier: Apache-2.0
import base64
import datetime as dt
import gzip
import subprocess
import threading

import pytest
from hlidskjalf_core.change import followup, forecast, observe, worker
from hlidskjalf_core.change.models import FOLLOW_UPS, Change, Look, Result, Unit
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import State
from test_cve import host
from test_preflight import NOW, answer, make

BOOT = "0b0b0b0b-0000-4000-8000-00000000000"


def installed(**versions):
    text = "\n\n".join(
        f"Package: {name}\nStatus: install ok installed\nArchitecture: all\nVersion: {version}"
        for name, version in versions.items()
    )
    packed = base64.b64encode(gzip.compress(text.encode())).decode()
    return {"format": "dpkg-status", "gzip": packed}


def block(status="ok", **data):
    return {"status": status, "reason": "kaputt", "data": data}


def snapshot(**blocks):
    values = {
        "reboot": block(required=False, running_kernel="6.1", newest_installed_kernel="6.1"),
        "memory": block(total_kb=100, available_kb=90, used_percent=10),
    }
    return State("a", NOW, parse_document(host("debian", "13", **(values | blocks)), host="a"))


def units(*running, **more):
    return {name: Unit(file="enabled") for name in running} | more


def look(**more):
    values = {
        "boot": BOOT + "1",
        "units": units("nginx.service", "cron.service"),
        "config_files": {"/etc/old.dpkg-dist": 5},
        "ports": ["tcp 22", "tcp 443", "udp 323"],
        "containers": {"db": {"state": "running", "health": "healthy", "policy": "always"}},
        "levels": {"memory": "green", "disk": "yellow"},
    }
    return Look.model_validate({"at": NOW, "system": "running"} | values | more)


def judge(workspace, *, before=..., after=..., asked=None, state=..., packages=..., rebooted=False):
    return followup.judge(
        workspace,
        make("curl"),
        look() if before is ... else before,
        look() if after is ... else after,
        asked or answer(),
        snapshot() if state is ... else state,
        installed(curl="2", more="1") if packages is ... else packages,
        NOW,
        rebooted,
    )


def of(result, name):
    found = [check for check in result.checks if check.name == name]
    return found[0].result, " ".join(str(check.text) for check in found)


def test_nothing_changed(workspace):
    result = judge(workspace)
    assert [check.name for check in result.checks] == list(FOLLOW_UPS) and result.passed
    assert {check.result for check in result.checks if check.name != "cves"} == {Result.PASSED}


def containers(**changes):
    return {"db": {"state": "running", "health": "healthy", "policy": "always"} | changes}


BROKEN = Unit(broken=True, file="enabled")
OTHER_KERNEL = block(required=True, running_kernel="6.1", newest_installed_kernel="6.2")
FULL = block(total_kb=100, available_kb=1, used_percent=99)
CASES = [
    ("reachable", "failed", {"asked": {"state": "unreachable", "reason": "timeout"}}, "timeout"),
    ("packages", "failed", {"packages": installed(curl="1")}, "not as planned: curl"),
    ("packages", "failed", {"asked": answer(broken="half")}, "half"),
    ("packages", "warning", {"asked": answer(conflicts="old one")}, "old one"),
    ("packages", "unknown", {"packages": None}, "missing"),
    ("packages", "unknown", {"asked": answer(busy=["apt"])}, "apt"),
    ("reboot", "warning", {"state": snapshot(reboot=OTHER_KERNEL)}, "6.2 is installed"),
    ("reboot", "failed", {"state": snapshot(reboot=OTHER_KERNEL), "rebooted": True}, "6.2"),
    ("reboot", "unknown", {"state": snapshot(reboot=block("failed")), "rebooted": True}, ""),
    ("reboot", "passed", {"rebooted": True}, "kernel 6.1"),
    # services
    ("services", "failed", {"after": look(units=units("cron.service"))}, "nginx.service"),
    (
        "services",
        "failed",
        {"after": look(units=units("cron.service", **{"nginx.service": BROKEN}))},
        "Failed or constantly restarting since the update: nginx.service",
    ),
    (
        "services",
        "failed",
        {"after": look(units=units("nginx.service", "cron.service", **{"x.mount": BROKEN}))},
        "x.mount",
    ),
    (
        "services",
        "passed",
        {
            "before": look(units=units("cron.service", **{"x.service": BROKEN})),
            "after": look(units=units("cron.service", **{"x.service": BROKEN})),
        },
        "",
    ),
    (
        "services",
        "failed",
        {"after": look(units=units("nginx.service", **{"cron.service": Unit(restarts=2)}))},
        "cron.service",
    ),
    (
        "services",
        "warning",
        {"after": look(units=units("nginx.service", **{"cron.service": Unit(restarts=1)}))},
        "by themselves",
    ),
    (
        "services",
        "failed",
        {
            "before": look(units=units(**{"cron.service": Unit(restarts=5)})),
            "after": look(units=units(**{"cron.service": Unit(restarts=3)}), boot=BOOT + "2"),
        },
        "cron.service",
    ),
    (
        "services",
        "passed",
        {
            "before": look(
                units=units(
                    "s.socket", **{"s.service": Unit(file="disabled", triggers=["s.socket"])}
                )
            ),
            "after": look(units=units("s.socket")),
        },
        "",
    ),
    (
        "services",
        "failed",
        {
            "before": look(
                units=units(
                    "s.socket", **{"s.service": Unit(file="disabled", triggers=["s.socket"])}
                )
            ),
            "after": look(units=units("x.service")),
        },
        "s.socket, s.service",
    ),
    (
        "services",
        "warning",
        {"before": look(units=units("cron.service", **{"p.service": Unit(file="static")}))},
        "p.service",
    ),
    (
        "services",
        "passed",
        {"before": look(units=units("cron.service", "NetworkManager-dispatcher.service"))},
        "",
    ),
    (
        "services",
        "passed",
        {
            "after": look(
                units=units(
                    "nginx.service",
                    "cron.service",
                    **{"systemd-journald.service": Unit(restarts=1)},
                )
            )
        },
        "",
    ),
    (
        "services",
        "warning",
        {"before": look(units=units("nginx.service", "cron.service", "once.timer"))},
        "can be intended: once.timer",
    ),
    (
        "services",
        "warning",
        {"before": look(units=units("cron.service", **{"v.socket": Unit(file="generated")}))},
        "can be intended: v.socket",
    ),
    (
        "services",
        "failed",
        {"before": look(units=units("cron.service", **{"old.service": Unit(file="generated")}))},
        "No longer running since the update: old.service",
    ),
    ("services", "unknown", {"before": look(units=None)}, ""),
    ("services", "unknown", {"after": None}, ""),
    # ports
    ("ports", "failed", {"after": look(ports=["tcp 22", "udp 323"])}, "tcp 443"),
    ("ports", "failed", {"after": look(ports=["tcp 22", "tcp 443 (local)", "udp 323"])}, "443"),
    ("ports", "warning", {"after": look(ports=["tcp 22", "tcp 443"])}, "udp 323"),
    (
        "ports",
        "warning",
        {"after": look(ports=["tcp 22", "tcp 443", "udp 323", "tcp 8080"])},
        "Open since the update: tcp 8080",
    ),
    (
        "ports",
        "passed",
        {"before": look(ports=["tcp 22", "tcp 40000"]), "after": look(ports=["tcp 22"])},
        "",
    ),
    ("ports", "unknown", {"after": look(ports=["tcp 22"], ports_complete=False)}, "Not all"),
    ("ports", "unknown", {"before": look(ports=None)}, ""),
    # containers
    ("containers", "failed", {"after": look(containers=containers(state="exited"))}, "db"),
    ("containers", "failed", {"after": look(containers=containers(health="unhealthy"))}, "db"),
    ("containers", "unknown", {"after": look(containers=containers(health="starting"))}, "db"),
    ("containers", "failed", {"after": look(containers={})}, "db"),
    (
        "containers",
        "warning",
        {"before": look(containers=containers(policy="no")), "after": look(containers={})},
        "db",
    ),
    ("containers", "unknown", {"after": look(containers=None)}, ""),
    ("containers", "passed", {"before": look(containers={})}, "There are no containers."),
    (
        "containers",
        "unknown",
        {"after": look(containers={}, containers_complete=False)},
        "Not all",
    ),
    # configuration files
    (
        "config_files",
        "warning",
        {"after": look(config_files={"/etc/old.dpkg-dist": 5, "/etc/a.rpmnew": 6})},
        "were kept, new versions are next to them: /etc/a.rpmnew",
    ),
    ("config_files", "warning", {"after": look(config_files={"/etc/old.dpkg-dist": 9})}, "old"),
    (
        "config_files",
        "warning",
        {"after": look(config_files={"/etc/a.rpmsave": 6})},
        "were replaced, copies: /etc/a.rpmsave",
    ),
    ("config_files", "unknown", {"after": look(config_files=None)}, ""),
    # rating
    ("rating", "failed", {"state": snapshot(memory=FULL)}, "99 %"),
    (
        "rating",
        "warning",
        {
            "state": snapshot(load=block(load15=99, cpu_count=1)),
            "before": look(levels={"load": "green"}),
        },
        "",
    ),
    ("rating", "unknown", {"before": None}, ""),
]


@pytest.mark.parametrize(("name", "result", "given", "text"), CASES)
def test_results(workspace, name, result, given, text):
    found, texts = of(judge(workspace, **given), name)
    assert found == result and text in texts


def test_every_result_occurs():
    seen = {}
    for name, result, *_ in CASES:
        seen.setdefault(name, set()).add(result)
    assert set(seen) == set(FOLLOW_UPS) - {"cves"}
    for name in ("packages", "reboot", "services", "ports", "containers"):
        assert {"failed", "warning", "unknown"} <= seen[name], name


def test_missing_packages():
    changes = [
        Change(action="upgrade", name="a", arch="all", old="1", new="2"),
        Change(action="install", name="b", arch="all", new="1"),
        Change(action="remove", name="c", arch="all", old="1"),
    ]
    assert forecast.missing(installed(a="2", b="1"), changes) == []
    assert forecast.missing(installed(a="1", c="1"), changes) == ["a", "b", "c"]


# --- waiting ------------------------------------------------------------------


@pytest.fixture
def quick(monkeypatch):
    for name in ("FIRST_SECONDS", "AGAIN_SECONDS"):
        monkeypatch.setattr(followup, name, 0)
    monkeypatch.setattr(followup, "SETTLE_SECONDS", 0.3)


def asking(monkeypatch, *answers):
    left, count = list(answers), []

    def ask(*_, **__):
        count.append(1)
        given = left.pop(0) if len(left) > 1 else left[0]
        return (given, snapshot() if given["state"] == "checked" else None)

    monkeypatch.setattr(observe, "ask", ask)
    return count


class Stored:
    def latest_snapshot(self, *_, **__):
        return NOW, installed(curl="2")


def ran(*names, system="running"):
    values = {name: {"file": "enabled"} for name in names}
    return answer(running={"boot": "b", "system": system, "units": values, "config_files": {}})


def run(workspace, **more):
    before = look(units=units("nginx.service"), ports=None, containers=None)
    return followup.check(workspace, Stored(), make("curl"), before, **more)


def test_services_get_time_to_start(workspace, monkeypatch, quick):
    late = [{"state": "unreachable"}, ran("x.service"), ran("nginx.service", system="starting")]
    count = asking(monkeypatch, *late, ran("nginx.service"))
    result = run(workspace)
    assert result.passed and len(count) == 4
    assert of(result, "cves")[0] == "unknown", "without vulnerability data"


def test_a_service_that_stays_away(workspace, monkeypatch, quick):
    count = asking(monkeypatch, ran("x.service"))
    result = run(workspace)
    assert not result.passed and of(result, "services")[0] == "failed" and len(count) > 1


def test_leaving(workspace, monkeypatch, quick):
    cancel = threading.Event()
    cancel.set()
    assert run(workspace, cancel=cancel) is None


# --- what the worker looks at -------------------------------------------------


def test_units(monkeypatch):
    text = """Id=ssh.service
ActiveState=active
SubState=running
UnitFileState=disabled
NRestarts=1
TriggeredBy=ssh.socket x.timer

Id=ssh.socket
ActiveState=active
SubState=listening
UnitFileState=enabled

Id=once.service
ActiveState=active
SubState=exited

Id=loop.service
ActiveState=activating
SubState=auto-restart
NRestarts=7

Id=data.mount
ActiveState=failed
SubState=failed

Id=user@1000.service
ActiveState=active
SubState=running
"""
    monkeypatch.setattr(worker, "_systemctl", lambda *_: text)
    found = worker._units()
    assert list(found) == ["ssh.service", "ssh.socket", "loop.service", "data.mount"]
    assert found["ssh.service"] == {
        "broken": False,
        "file": "disabled",
        "restarts": 1,
        "triggers": ["ssh.socket", "x.timer"],
    }
    assert found["loop.service"]["broken"] and found["data.mount"]["broken"]
    monkeypatch.setattr(worker, "_systemctl", lambda *_: "")
    assert worker._units() is None


@pytest.fixture
def idle(monkeypatch, tmp_path):
    started = []

    def start(command, **_):
        started.append(command)
        return subprocess.CompletedProcess(command, idle.code, idle.text)

    idle.code, idle.text = 0, b""
    monkeypatch.setattr(worker, "BASE", str(tmp_path / "base"))
    monkeypatch.setattr(worker, "SYSTEMD", str(tmp_path))
    monkeypatch.setattr(worker, "_boot", lambda: BOOT + "1")
    monkeypatch.setattr(worker, "_apt_busy", list)
    monkeypatch.setattr(worker.subprocess, "run", start)
    monkeypatch.setattr(worker.os, "geteuid", lambda: 0)
    idle.started = started
    return idle


def reboot(boot):
    return worker.answer({"command": "reboot", "manager": "apt", "boot": boot})


def test_the_server_restarts_only_once(idle, monkeypatch):
    assert reboot(BOOT + "1") == {"state": "rebooting"}
    assert idle.started[0][-3:] == ["systemctl", "--no-block", "reboot"]
    idle.code, idle.text = 1, b"Failed to start: Unit x.timer was already loaded"
    assert reboot(BOOT + "1") == {"state": "rebooting"}
    count = len(idle.started)
    assert reboot(BOOT + "2") == {"state": "rebooted", "boot": BOOT + "1"}
    assert len(idle.started) == count, "it was restarted since"


def test_when_the_server_does_not_restart(idle, monkeypatch):
    assert reboot("; reboot")["state"] == "invalid"
    assert idle.started == []
    idle.code, idle.text = 1, b"no bus"
    assert reboot(BOOT + "1") == {"state": "unsupported", "reason": "no bus"}
    monkeypatch.setattr(worker, "_apt_busy", lambda: ["/var/lib/dpkg/lock"])
    assert reboot(BOOT + "1")["state"] == "busy"


def test_config_files(monkeypatch, tmp_path):
    (tmp_path / "x").mkdir()
    for name in ("a.conf", "a.conf.rpmnew", "x/b.dpkg-dist"):
        (tmp_path / name).touch()
    walk = worker.os.walk
    monkeypatch.setattr(worker.os, "walk", lambda _: walk(tmp_path))
    found = worker._config_files()
    assert sorted(found) == [f"{tmp_path}/a.conf.rpmnew", f"{tmp_path}/x/b.dpkg-dist"]
    assert all(at > dt.datetime(2020, 1, 1).timestamp() for at in found.values())
