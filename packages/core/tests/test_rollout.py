# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811
"""Approvals, their order and the protocol. The worker is the real one, see test_change.py."""

import datetime as dt
import json
import sqlite3
import threading

import pytest
from hlidskjalf_core import redact
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.change import approval, jobs, plan, protocol, rollout
from hlidskjalf_core.change.models import (
    CHECKS,
    FOLLOW_UPS,
    Change,
    Check,
    End,
    FollowUp,
    Look,
    Result,
)
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import ChangeError, CollectError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from test_change import approved, cleared, database, direct, make_plan, server

__all__ = ["database", "direct", "server"]  # fixtures

SECRET = "Kn4rz-blau!"


def fine(given, rebooted=False, **results):
    checks = [
        Check(name=name, result=results.get(name, Result.PASSED), text=Text(f"{name}…"))
        for name in FOLLOW_UPS
    ]
    values = {"plan": given.id, "host": given.host, "checked_at": dt.datetime.now(dt.UTC)}
    return FollowUp(**values, rebooted=rebooted, checks=checks)


def plan_of(host, number=None, **more):
    given = make_plan(**more)
    return given.model_copy(update={"host": host, "id": (number or host) * 32})


A, B, C = (plan_of(name) for name in "abc")


@pytest.fixture
def servers(workspace, database, direct, monkeypatch):
    """Three servers. `broken` names those whose package fails, `asked` what they were asked."""
    real = jobs._ask

    class Servers:
        def __init__(self):
            self.broken, self.asked, self.checks, self.folder = set(), [], {}, direct
            self.follow_ups = {}

        def started(self):
            return [host for host, command in self.asked if command == "start"]

    servers = Servers()

    def ask(workspace, host, request, credentials, **options):
        servers.asked.append((host, request["command"]))
        marker = direct / "broken"
        if host in servers.broken:
            marker.touch()
        elif request["command"] == "start":
            marker.unlink(missing_ok=True)
        return real(workspace, host, request, credentials, **options)

    def check(workspace, database, given, **_):
        servers.asked.append((given.host, "check"))
        return servers.checks.get(given.host) or cleared(given)

    monkeypatch.setattr(jobs, "_ask", ask)

    def look(workspace, database, given, before, *, rebooted=False, **_):
        servers.asked.append((given.host, "follow up"))
        return servers.follow_ups.get(given.host) or fine(given, rebooted=rebooted)

    monkeypatch.setattr(rollout.preflight, "check", check)
    monkeypatch.setattr(rollout.followup, "check", look)
    return servers


def carry_out(workspace, database, name, seen=None, **options):
    on_progress = seen.append if seen is not None else lambda _: None
    return rollout.run(workspace, database, name, on_progress, **options)


def states(database, name):
    return [server.state for server in protocol.record(database, name).servers]


# --- order, stopping and cancelling -------------------------------------------


def test_one_server_after_the_other(workspace, database, servers):
    name, seen = approved(workspace, database, B, A), []
    assert carry_out(workspace, database, name, seen).state == "done"
    order = [(p.host, p.phase) for p in seen if p.phase != "updating"]
    phases = ("checking", "checked", "following_up", "followed_up")
    assert order == [(host, phase) for host in "ba" for phase in phases]
    assert servers.started() == ["b", "a"], "in the order of the approval"
    assert states(database, name) == ["done", "done"]


def test_a_failing_package_stops_everything(workspace, database, servers):
    servers.broken = {"b"}
    name = approved(workspace, database, A, B, C)
    end = carry_out(workspace, database, name)
    assert (end.state, end.host) == ("failed", "b") and "failed" in str(end.reason)
    assert not [host for host, _ in servers.asked if host == "c"], "not even asked"
    assert states(database, name) == ["done", "failed", "untouched"]
    record = protocol.record(database, name)
    assert "E: broken" in record.servers[1].output(database) and record.end == end


def test_a_blocked_check_stops_before_the_server(workspace, database, servers):
    servers.checks["a"] = cleared(A, Result.BLOCKED)
    name = approved(workspace, database, A, B)
    end = carry_out(workspace, database, name)
    assert (end.state, end.host) == ("failed", "a") and "not cleared" in str(end.reason)
    assert servers.started() == [] and states(database, name) == ["untouched"] * 2
    assert protocol.record(database, name).servers[0].preflight.blocked, "the reason is kept"


def test_cancelling_finishes_the_current_server(workspace, database, servers):
    name, control = approved(workspace, database, A, B), rollout.Control()

    def stop(progress):
        if progress.phase == "updating":
            control.stop.set()

    end = rollout.run(workspace, database, name, stop, control=control)
    assert end == End(state="cancelled", host="b") and states(database, name) == [
        "done",
        "untouched",
    ]


def test_cancelling_during_the_check(workspace, database, servers):
    name, control = approved(workspace, database, A), rollout.Control()
    end = rollout.run(workspace, database, name, lambda _: control.stop.set(), control=control)
    assert end.state == "cancelled" and servers.started() == []


def test_closing_the_app_leaves_the_job_alone(workspace, database, servers):
    (servers.folder / "wait").touch()
    name, control = approved(workspace, database, A, B), rollout.Control()

    def close(progress):
        if progress.phase == "updating":
            control.close()

    assert rollout.run(workspace, database, name, close, control=control).state == "left"
    assert states(database, name) == ["open", "untouched"]
    # Nothing else starts there before the end is known.
    other = approved(workspace, database, plan_of("a", "d"))
    with pytest.raises(ChangeError, match="not known yet"):
        carry_out(workspace, database, other)
    (servers.folder / "wait").unlink()
    jobs.resume(workspace, database, lambda _: None)
    assert protocol.record(database, name).servers[0].unfinished, "nobody has looked yet"
    assert states(database, name) == ["done", "untouched"], "resuming completes the protocol"
    assert servers.started() == ["a"], "but never goes on with the next server"
    assert carry_out(workspace, database, other).state == "done"


def test_an_unknown_end_stops(workspace, database, servers, monkeypatch):
    monkeypatch.setattr(jobs, "PATIENCE_SECONDS", 0)
    monkeypatch.setattr(jobs, "_ask", lambda *_, **__: {"state": "unreachable", "reason": "gone"})
    name = approved(workspace, database, A, B)
    assert carry_out(workspace, database, name).state == "failed"
    assert states(database, name) == ["open", "untouched"]


def test_errors_are_an_end_too(workspace, database, servers, monkeypatch):
    def fail(error):
        def ask(*_, **__):
            raise error

        monkeypatch.setattr(jobs, "_ask", ask)

    fail(CollectError("Ansible cannot be started: {reason}", reason="x"))
    name = approved(workspace, database, A, B)
    assert str(carry_out(workspace, database, name).reason) == "Ansible cannot be started: x"
    database._connection.execute("DELETE FROM jobs")
    fail(RuntimeError("bug"))
    name = approved(workspace, database, A, B)
    with pytest.raises(RuntimeError):
        carry_out(workspace, database, name)
    assert protocol.record(database, name).end.state == "failed"


def test_only_one_rollout_at_a_time(workspace, database, servers):
    first, second = approved(workspace, database, A), approved(workspace, database, B)
    refused = []

    def other():
        with Database(database.path) as own:
            try:
                carry_out(workspace, own, second)
            except ChangeError as exc:
                refused.append(str(exc))

    def watch(progress):
        if progress.phase == "checking":
            assert rollout.running(database)
            thread = threading.Thread(target=other)
            thread.start()
            thread.join()

    assert rollout.run(workspace, database, first, watch).state == "done"
    assert refused == ["Another update is running in this workspace."]
    assert not rollout.running(database)
    assert carry_out(workspace, database, second).state == "done", "it was not used up"


# --- the check afterwards, and restarting --------------------------------------


def test_a_failed_follow_up_stops(workspace, database, servers):
    servers.follow_ups["a"] = fine(A, services=Result.FAILED, ports=Result.WARNING)
    name = approved(workspace, database, A, B)
    end = carry_out(workspace, database, name)
    assert (end.state, end.host) == ("failed", "a") and "not everything is fine: services…" in str(
        end.reason
    )
    assert servers.started() == ["a"] and states(database, name) == ["done", "untouched"]
    assert not protocol.record(database, name).servers[0].follow_up.passed


@pytest.mark.parametrize(
    ("results", "passed"),
    [
        ({}, True),
        ({"services": Result.UNKNOWN}, False),
        ({"packages": Result.UNKNOWN}, False),
        ({"containers": Result.UNKNOWN, "cves": Result.UNKNOWN, "ports": Result.WARNING}, True),
        ({"ports": Result.FAILED}, False),
    ],
)
def test_when_the_next_server_may_start(results, passed):
    found = fine(A, **results)
    assert found.passed is passed
    found.checks.pop()
    assert not found.passed, "incomplete"


def test_a_failed_update_is_looked_at_but_not_restarted(workspace, database, servers):
    servers.broken = {"a"}
    name = approved(workspace, database, A, reboots=["a"])
    assert "failed" in str(carry_out(workspace, database, name).reason)
    assert ("a", "follow up") in servers.asked and ("a", "reboot") not in servers.asked


BEFORE = Look(at=dt.datetime.now(dt.UTC), boot="old")


@pytest.fixture
def boots(servers, monkeypatch):
    """What the servers answer when they are told to restart, or asked whether they did."""
    real, answers = jobs._ask, []

    def ask(workspace, host, request, credentials, **options):
        if request["command"] not in ("reboot", "check"):
            return real(workspace, host, request, credentials, **options)
        servers.asked.append((host, request["command"]))
        return answers.pop(0) if len(answers) > 1 else answers[0]

    monkeypatch.setattr(jobs, "_ask", ask)
    monkeypatch.setattr(rollout, "BOOT_POLL_SECONDS", 0)
    for given in (A, B):
        servers.checks[given.host] = cleared(given, before=BEFORE)
    return answers


GONE = {"state": "unreachable", "reason": "timeout"}


def test_restarting(workspace, database, servers, boots):
    boots += [{"state": "rebooting"}, GONE, GONE, {"state": "rebooted", "boot": "new"}]
    name = approved(workspace, database, A, B, reboots=["a"])
    assert carry_out(workspace, database, name).state == "done"
    first, second = protocol.record(database, name).servers
    assert first.finished_at <= first.reboot_at <= first.rebooted_at and first.follow_up.rebooted
    assert second.reboot_at is None and not second.follow_up.rebooted
    assert [host for host, command in servers.asked if command == "reboot"] == ["a"] * 4


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (
            [{"state": "rebooting"}, GONE],
            "fine: The server did not come back within 0.0 minutes: timeout",
        ),
        ([{"state": "rebooting"}], "fine: The server did not restart within 0.0 minutes."),
    ],
)
def test_a_server_that_does_not_come_back(
    workspace, database, servers, boots, monkeypatch, answers, reason
):
    monkeypatch.setattr(rollout, "BOOT_SECONDS", 0.3)
    boots += answers
    name = approved(workspace, database, A, B, reboots=["a"])
    end = carry_out(workspace, database, name)
    assert (end.state, end.host) == ("failed", "a") and reason in str(end.reason)
    assert states(database, name) == ["done", "untouched"] and servers.started() == ["a"]


def test_a_refused_restart(workspace, database, servers, boots):
    boots.append({"state": "busy", "reason": "apt"})
    name = approved(workspace, database, A, B, reboots=["a"])
    assert "could not be restarted: apt" in str(carry_out(workspace, database, name).reason)
    record = protocol.record(database, name).servers[0]
    assert record.follow_up and not record.follow_up.rebooted and not record.rebooted_at


def test_no_restart_after_the_maintenance_window(workspace, database, servers, boots):
    def close(progress):
        if progress.phase == "updating":
            (workspace.root / "policies.yaml").write_text(
                "version: 1\nlocks: [{hosts: [a], reason: Betrieb}]\n"
            )

    name = approved(workspace, database, A, reboots=["a"])
    end = rollout.run(workspace, database, name, close)
    assert "not restarted" in str(end.reason) and ("a", "reboot") not in servers.asked
    assert protocol.record(database, name).servers[0].follow_up, "still looked at"


def test_restarts_need_their_own_approval(workspace, database, servers, boots):
    with pytest.raises(ChangeError, match="b does not exist"):
        approved(workspace, database, A, reboots=["b"])
    assert carry_out(workspace, database, approved(workspace, database, A)).state == "done"
    assert ("a", "reboot") not in servers.asked


def test_closing_the_app_during_a_restart(workspace, database, servers, boots):
    boots += [{"state": "rebooting"}, {"state": "checked", "running": {"boot": "old"}}]
    name, control = approved(workspace, database, A, B, reboots=["a"]), rollout.Control()

    def close(progress):
        if progress.phase == "rebooting":
            control.close()

    assert rollout.run(workspace, database, name, close, control=control).state == "left"
    assert protocol.record(database, name).servers[0].unfinished
    boots.append({"state": "checked", "running": {"boot": "new"}})
    count = len(servers.asked)
    rollout.resume(workspace, database, lambda _: None)
    first, second = protocol.record(database, name).servers
    assert first.rebooted_at and first.follow_up.rebooted and second.state == "untouched"
    assert "reboot" not in [command for _, command in servers.asked[count:]], "only looked"
    count = len(servers.asked)
    rollout.resume(workspace, database, lambda _: None)
    assert len(servers.asked) == count, "nothing is left to do"


def test_an_approved_restart_does_not_start_later(workspace, database, servers, boots):
    boots.append(GONE)
    (servers.folder / "wait").touch()
    name, control = approved(workspace, database, A, reboots=["a"]), rollout.Control()

    def close(progress):
        if progress.phase == "updating":
            control.close()

    assert rollout.run(workspace, database, name, close, control=control).state == "left"
    (servers.folder / "wait").unlink()
    rollout.resume(workspace, database, lambda _: None)
    record = protocol.record(database, name).servers[0]
    assert record.state == "done" and record.follow_up and not record.reboot_at
    assert "reboot" not in [command for _, command in servers.asked]


# --- nothing without a valid approval -----------------------------------------


def later(monkeypatch, **delta):
    moment = dt.datetime.now(dt.UTC) + dt.timedelta(**delta)
    monkeypatch.setattr(approval, "_now", lambda: moment)
    return moment


def test_an_approval_counts_once(workspace, database, servers):
    name = approved(workspace, database, A)
    assert carry_out(workspace, database, name).state == "done"
    with pytest.raises(ChangeError, match="used already"):
        carry_out(workspace, database, name)
    with pytest.raises(ChangeError, match="used already"):
        jobs.run(workspace, database, name, "a", cleared(A), lambda _: None)
    assert servers.started() == ["a"]


def test_what_is_not_approved_does_not_start(
    workspace,
    database,
    servers,
    registry,
    tmp_path,
):
    name = approved(workspace, database, A)
    other = registry.create(tmp_path / "other", "Andere", production=False)
    for where, which in ((workspace, "0" * 32), (workspace, A.id), (other, name)):
        with pytest.raises(ChangeError, match="no approval"):
            carry_out(where, database, which)
    with pytest.raises(ChangeError, match="no approval"):
        jobs.run(workspace, database, name, "b", cleared(B), lambda _: None)
    # The check of another plan for the same server.
    with pytest.raises(ChangeError, match="not cleared"):
        jobs.run(workspace, database, name, "a", cleared(plan_of("a", "d")), lambda _: None)
    assert servers.asked == []


@pytest.mark.parametrize("delta", [{"hours": 25}, {"minutes": -5}])
def test_an_approval_expires(workspace, database, servers, monkeypatch, delta):
    name = approved(workspace, database, A)
    later(monkeypatch, **delta)
    with pytest.raises(ChangeError, match="expired"):
        carry_out(workspace, database, name)
    assert servers.asked == []


def test_it_can_expire_between_two_servers(workspace, database, servers, monkeypatch):
    name = approved(workspace, database, A, B)

    def wait(progress):
        if progress.host == "b" and progress.phase == "checking":
            moment = later(monkeypatch, hours=25)
            servers.checks["b"] = cleared(B, checked_at=moment)

    end = rollout.run(workspace, database, name, wait)
    assert (end.state, end.host) == ("failed", "b") and "expired" in str(end.reason)
    assert servers.started() == ["a"]


def test_the_approved_plan_counts_and_not_the_one_in_memory(workspace, database, servers):
    given = plan_of("a")
    name = approved(workspace, database, given)
    given.changes[0].new = "6.6.6"
    given.changes.append(Change(action="remove", name="sudo", arch="amd64", old="1"))
    assert carry_out(workspace, database, name).state == "done"
    log = (servers.folder / "apt.log").read_text()
    assert "libc6:amd64=1:2.0-1" in log and "6.6.6" not in log and "sudo" not in log


def with_warning(given, template, **params):
    checks = [Check(name=n, result=Result.PASSED, text=Text("…")) for n in CHECKS if n != "space"]
    text = Text(template, **params)
    return cleared(given, checks=[*checks, Check(name="space", result=Result.WARNING, text=text)])


def test_a_new_warning_needs_a_new_approval(workspace, database, servers):
    database.add_plan(A.id, "a", A.created_at, A.model_dump(mode="json"))
    shown = with_warning(A, "{path} gets tight: {free}", path="/", free=400)
    for now, state in (
        (with_warning(A, "{path} gets tight: {free}", path="/", free=390), "done"),
        (with_warning(A, "{path} gets tight: {free}", path="/var", free=400), "failed"),
        (with_warning(A, "Something else"), "failed"),
        (cleared(A), "done"),
    ):
        servers.checks["a"] = now
        name = approval.approve(workspace, database, [shown]).id
        end = carry_out(workspace, database, name)
        assert end.state == state
        assert state == "done" or "needs a new approval" in str(end.reason)
    assert len(servers.started()) == 2


def test_what_cannot_be_approved(workspace, database, servers):
    removes = plan_of("c")
    removes.changes.append(Change(action="remove", name="old", arch="amd64", old="1"))
    empty = plan_of("d", changes=[])
    for given in (A, removes, empty):
        database.add_plan(given.id, given.host, NOW, given.model_dump(mode="json"))

    def refused(*preflights, reason, **more):
        with pytest.raises(ChangeError, match=reason):
            approval.approve(workspace, database, preflights, **more)

    refused(reason="No server")
    refused(cleared(A), cleared(A), reason="twice")
    refused(cleared(B), reason="does not exist")
    refused(cleared(A, host="b"), reason="does not exist")
    refused(cleared(A, Result.BLOCKED), reason="not cleared")
    refused(cleared(A, checked_at=NOW - dt.timedelta(minutes=16)), reason="not cleared")
    refused(cleared(empty), reason="not cleared")
    refused(cleared(removes), reason="not confirmed: old")
    refused(cleared(removes), reason="not confirmed", removals={"a": ["old"], "c": ["new"]})
    assert database.approvals() == [] and servers.asked == []
    assert approval.approve(workspace, database, [cleared(removes)], removals={"c": ["old"]})


NOW = dt.datetime.now(dt.UTC)


def test_production_needs_its_name(workspace, database, servers):
    before = approved(workspace, database, A)
    # Changed in the file, while the app still holds the old settings.
    workspaces.save_settings(workspace, production=True)
    assert workspace.config.production is False
    for typed in ("", "beispiel", "Beispiel 2"):
        with pytest.raises(ChangeError, match="has to be typed: Beispiel"):
            approved(workspace, database, A, typed_name=typed)
    with pytest.raises(ChangeError, match="since the approval"):
        carry_out(workspace, database, before)
    assert servers.asked == []
    name = approved(workspace, database, A, typed_name="Beispiel")
    assert carry_out(workspace, database, name).state == "done"
    assert protocol.record(database, name).approval.production


# --- the protocol -------------------------------------------------------------


def test_the_protocol_is_complete(workspace, database, servers, monkeypatch):
    monkeypatch.setattr(approval.getpass, "getuser", lambda: "bjo")
    name = approved(workspace, database, A)
    assert protocol.record(database, name).began_at is None
    carry_out(workspace, database, name)
    (record,) = protocol.records(database)
    (entry,) = record.servers
    assert record.approval.user == "bjo" and record.approval.approved_at <= record.began_at
    assert record.began_at <= entry.started_at <= entry.finished_at <= record.ended_at
    assert entry.load_plan(database).changes == A.changes
    assert entry.approved.checks and entry.preflight.checks and entry.exit_code == 0
    assert "Setting up" in entry.output(database)
    assert plan.load(database, A.id) and protocol.record(database, "0" * 32) is None


def test_the_protocol_cannot_be_changed(workspace, database, servers):
    carry_out(workspace, database, approved(workspace, database, A))
    for change in (
        "UPDATE protocol SET payload = '{}'",
        "UPDATE plans SET payload = '{}'",
        "UPDATE jobs SET result = '{}'",
        "UPDATE jobs SET request = '{}'",
    ):
        with pytest.raises(sqlite3.IntegrityError, match="cannot be changed"):
            database._connection.execute(change)


def test_it_expires_as_a_whole(workspace, database, servers):
    old = A.model_copy(update={"created_at": NOW - dt.timedelta(days=2)})
    name = approved(workspace, database, old)
    carry_out(workspace, database, name)
    database.purge(30, now=NOW + dt.timedelta(days=29))
    assert states(database, name) == ["done"] and plan.load(database, A.id), "plan is still used"
    database.purge(30, now=NOW + dt.timedelta(days=31))
    left = [
        database._connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        for table in ("protocol", "jobs", "plans")
    ]
    assert left == [0, 0, 0]


def test_an_open_job_keeps_its_protocol(workspace, database):
    name = approved(workspace, database, A)
    database.add_job("1" * 32, "a", NOW, {}, name)
    database.purge(30, now=NOW + dt.timedelta(days=99))
    assert states(database, name) == ["open"] and plan.load(database, A.id)


# --- no secrets in it ---------------------------------------------------------


def test_no_secret_reaches_the_database(workspace, database, server, monkeypatch):
    """The whole way through Ansible, with a package script that prints credentials."""
    apt = server.parent / "bin/apt-get"
    noise = (
        f"echo 'sudo said {SECRET}'; echo 'Err https://user:geheim1@repo.example/ x'; "
        "echo 'DB_PASSWORD=geheim2'; "
    )
    apt.write_text(apt.read_text().replace('echo "Setting up ü"', noise + 'echo "Setting up ü"'))
    monkeypatch.setattr(rollout.preflight, "check", lambda w, d, given, **_: cleared(given))
    monkeypatch.setattr(rollout.followup, "check", lambda w, d, given, *_, **__: fine(given))
    known = {"a": Credentials(ssh=SECRET)}
    seen = []
    name = approved(workspace, database, A)
    end = carry_out(workspace, database, name, seen, credentials=known)
    assert end.state == "done", end
    output = protocol.record(database, name).servers[0].output(database)
    assert "Setting up ü" in output and output.count(redact.HIDDEN) == 3
    dump = "\n".join(database._connection.iterdump()) + repr(seen)
    for secret in (SECRET, json.dumps(SECRET), "geheim1", "geheim2"):
        assert secret not in dump


def test_reasons_are_cleaned_too(workspace, monkeypatch):
    def run(playbook, workspace, work, *_, **__):
        answer = {"rc": 1, "stderr": f"sudo: {SECRET} is wrong", "msg": "non-zero"}
        (work / "answer.json").write_text(json.dumps(answer))
        return ""

    monkeypatch.setattr(jobs.playbook, "run", run)
    answer = jobs._ask(workspace, "a", {"command": "list"}, Credentials(sudo=SECRET))
    assert answer == {"state": "denied", "reason": f"sudo: {redact.HIDDEN} is wrong"}


@pytest.mark.parametrize(
    ("text", "result"),
    [
        ("https://bob:pw@host/x and ssh://git@host", "https://•••@host/x and ssh://•••@host"),
        ("password: abc, rest", "password: •••, rest"),
        ('{"api_key": "a b", "n": 1}', '{"api_key": •••, "n": 1}'),
        ("Authorization: Bearer abc.def", "Authorization: Bearer •••"),
        (
            "x\n-----BEGIN RSA PRIVATE KEY-----\nMII\n-----END RSA PRIVATE KEY-----\ny",
            "x\n•••\ny",
        ),
        ("-----BEGIN PRIVATE KEY-----\nMII", "•••"),
        ("Setting up passwd (1:4.13) ...", "Setting up passwd (1:4.13) ..."),
        ("Unpacking libsecret-1-0:amd64 (0.21) ...", "Unpacking libsecret-1-0:amd64 (0.21) ..."),
        ("Setting up passwd:amd64 (4.1)", "Setting up passwd:amd64 (4.1)"),
    ],
)
def test_patterns(text, result):
    assert redact.clean(text) == result


def test_known_passwords():
    known = Credentials(ssh="abcd", sudo="abcdefgh")
    assert redact.clean("abcdefgh abcd", known) == "••• •••"
    assert redact.clean("an ordinary text", Credentials(ssh="a")) == "an ordinary text"
