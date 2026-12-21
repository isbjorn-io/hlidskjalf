# SPDX-License-Identifier: Apache-2.0
"""Jobs with the real worker. Only systemd and the package managers are replaced.

Most tests start the launcher directly, because Ansible takes seconds for every question.
"""

import datetime as dt
import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
from hlidskjalf_core.change import approval, jobs, worker
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import CHECKS, Change, Check, Plan, Preflight, Result
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text

PROGRAMS = {
    "id": "echo 0",
    # Like systemd: starts the job apart from the caller and knows whether it runs.
    "systemd-run": """[ -e $FAKE/no-systemd ] && { echo "Failed to connect to bus" >&2; exit 1; }
echo "$@" >> $FAKE/systemd-run.log
while [ "$1" != --unit ]; do shift; done; unit=$2
while [ "${1#/}" = "$1" ]; do shift; done
cgroup=$FAKE/system.slice/$unit; mkdir -p $cgroup
setsid sh -c 'd=$1; shift; "$@"; rm -r $d' - $cgroup "$@" >/dev/null 2>&1 </dev/null &
echo $! | tee $FAKE/$unit > $cgroup/cgroup.procs""",
    "systemctl": "exit 127",
    "apt-get": """case " $* " in *" --simulate "*)
echo "Reading state information..."; cat $FAKE/offer
exit $(cat $FAKE/offer-code 2>/dev/null || echo 0);;
esac
echo "$@" >> $FAKE/apt.log; echo "Setting up ü"
while [ -e $FAKE/wait ]; do sleep 0.1; done
[ -e $FAKE/broken ] && { echo "E: broken"; exit 100; }
[ -e $FAKE/skips ] && exit 0
for a in "$@"; do case $a in -*|Dpkg*|DPkg*|install) ;; *=*) echo "${a#*=}" > "$FAKE/v-${a%%=*}";;
esac; done""",
    "apt-cache": "exit 0",
    "apt-mark": 'echo "$@" >> $FAKE/mark.log; [ $1 = showauto ] && cat $FAKE/auto 2>/dev/null',
    "dpkg-query": 'cat "$FAKE/v-$4" 2>/dev/null | sed "s/^/installed /"',
}
JOB = "0" * 32


@pytest.fixture
def server(workspace, tmp_path, monkeypatch):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "offer").write_text("Inst libc6 [1:1.0] (1:2.0-1 Debian:13/stable [amd64])\n")
    programs = tmp_path / "bin"
    programs.mkdir()
    for name, script in PROGRAMS.items():
        file = programs / name
        file.write_text(f"#!/bin/sh\nFAKE={fake}\n{script}\n")
        file.chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    source = jobs._source()
    for old, new in (
        ('BASE = "/var/lib/hlidskjalf"', f'BASE = "{tmp_path / "base"}"'),
        ('"PATH": "', f'"PATH": "{programs}:'),
        ('CGROUPS = "/sys/fs/cgroup"', f'CGROUPS = "{fake}"'),
        ('SYSTEMD = "/run/systemd/system"', f'SYSTEMD = "{fake}"'),
        ("os.geteuid() != 0", "False"),
    ):
        assert source.count(old) == 1
        source = source.replace(old, new)
    monkeypatch.setattr(jobs, "_source", lambda: source)
    monkeypatch.setattr(jobs, "POLL_SECONDS", 0.1)
    inventory = {"all": {"hosts": {"a": {"ansible_connection": "local"}}}}
    workspace.hosts_file.write_text(json.dumps(inventory))
    return fake


@pytest.fixture
def direct(server, monkeypatch):
    """Without Ansible in between."""

    def ask(workspace, host, request, credentials, **_):
        script = jobs.launcher(request)
        done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
        return jobs._read({"rc": done.returncode, "stdout": done.stdout, "stderr": done.stderr})

    monkeypatch.setattr(jobs, "_ask", ask)
    return server


@pytest.fixture
def database(tmp_path):
    with Database(tmp_path / "test.sqlite") as database:
        yield database


def make_plan(name="libc6", new="1:2.0-1", arch="amd64", **more):
    change = Change(action="upgrade", name=name, arch=arch, old="1:1.0", new=new)
    values = {"manager": "apt", "scope": "all", "changes": [change], **more}
    return Plan(id=JOB, host="a", created_at=dt.datetime.now(dt.UTC), **values)


PLAN = make_plan()


def cleared(given, result=Result.PASSED, **more):
    checks = [Check(name=name, result=result, text=Text("…")) for name in CHECKS]
    values = {"plan": given.id, "host": given.host, "checked_at": dt.datetime.now(dt.UTC)}
    return Preflight(**(values | {"checks": checks} | more))


def approved(workspace, database, *plans, **more):
    """A valid approval, as if the user had just seen the checks."""
    for given in plans:
        if not database.plan(given.id):
            database.add_plan(given.id, given.host, given.created_at, given.model_dump(mode="json"))
    return approval.approve(workspace, database, [cleared(p) for p in plans], **more).id


def start(workspace, database, on_status, **options):
    name = approved(workspace, database, PLAN)
    return jobs.run(workspace, database, name, "a", cleared(PLAN), on_status, **options)


def install(workspace, database, seen=None, **options):
    return start(
        workspace, database, seen.append if seen is not None else lambda _: None, **options
    )


def test_a_job_runs_to_its_end(workspace, database, server, tmp_path):
    (server / "auto").write_text("libc6:amd64\n")
    (server / "v-libc6:amd64").write_text("1:1.0\n")
    seen = []
    status = install(workspace, database, seen)
    assert (status.state, status.exit_code, status.finished) == ("done", 0, True)
    assert "Setting up ü" in status.output
    assert (server / "v-libc6:amd64").read_text().strip() == "1:2.0-1"
    command = (server / "apt.log").read_text()
    assert "--no-remove" in command and command.strip().endswith("libc6:amd64=1:2.0-1")
    assert "auto libc6:amd64" in (server / "mark.log").read_text(), "still a dependency"
    assert database.job_result(status.id)["state"] == "done" and database.open_jobs() == []
    assert list((tmp_path / "base/jobs").iterdir()) == [], "nothing stays on the server"


@pytest.mark.parametrize(
    ("marker", "code", "reason"), [("broken", 100, ""), ("skips", 0, "not as requested")]
)
def test_failures(workspace, database, direct, marker, code, reason):
    (direct / marker).touch()
    status = install(workspace, database)
    assert (status.state, status.exit_code) == ("failed", code) and reason in status.reason


def test_the_job_survives_the_app(workspace, database, server):
    """The app disappears while the job runs, and another start of it finds the result."""
    (server / "wait").touch()
    cancel = threading.Event()

    def gone(status):
        assert status.state == "running"
        cancel.set()

    status = start(workspace, database, gone, cancel=cancel)
    assert status.state == "running" and database.open_jobs() == [(status.id, "a")]
    # A second job has to wait, and does not disturb the first one.
    assert install(workspace, database).state == "busy"
    (server / "wait").unlink()
    (result,) = jobs.resume(workspace, database, lambda _: None)
    assert (result.id, result.state) == (status.id, "done")
    assert result.output.count("Setting up") == 1
    assert jobs.resume(workspace, database, lambda _: None) == []


def test_a_lost_answer_to_the_start(workspace, database, direct, monkeypatch):
    real, lost = jobs._ask, []

    def ask(workspace, host, request, credentials, **_):
        answer = real(workspace, host, request, credentials)
        if not lost:
            lost.append(answer)
            return {"state": "unreachable", "reason": "connection lost"}
        return answer

    monkeypatch.setattr(jobs, "_ask", ask)
    seen = []
    assert install(workspace, database, seen).state == "done"
    assert seen[0].state == "unreachable" and not seen[0].finished


def test_a_start_that_never_arrived(workspace, database, direct):
    database.add_job(JOB, "a", jobs.dt.datetime.now(jobs.dt.UTC), {}, "x")
    (status,) = jobs.resume(workspace, database, lambda _: None)
    assert status.state == "not_started"
    database.add_job("1" * 32, "a", jobs.dt.datetime.now(jobs.dt.UTC), {}, "y")
    database.mark_job_seen("1" * 32)
    (status,) = jobs.resume(workspace, database, lambda _: None)
    assert status.state == "lost"


@pytest.mark.parametrize("answer", ["denied", "locked", "busy", "unsupported"])
def test_a_refused_question_does_not_end_the_job(workspace, database, direct, monkeypatch, answer):
    real, count = jobs._ask, []

    def ask(workspace, host, request, credentials, **_):
        count.append(request["command"])
        if len(count) == 2:
            return {"state": answer, "reason": "sudo: a password is required"}
        return real(workspace, host, request, credentials)

    monkeypatch.setattr(jobs, "_ask", ask)
    (direct / "wait").touch()
    seen = []

    def watch(status):
        seen.append(status.state)
        if len(seen) == 2:
            (direct / "wait").unlink()

    status = start(workspace, database, watch)
    assert seen[:2] == ["running", "unreachable"] and status.state == "done"


def test_giving_up_keeps_the_job_open(workspace, database, direct, monkeypatch):
    monkeypatch.setattr(jobs, "_ask", lambda *_: {"state": "unreachable", "reason": "timeout"})
    monkeypatch.setattr(jobs, "PATIENCE_SECONDS", 0.3)
    status = install(workspace, database)
    assert status.state == "unreachable" and database.open_jobs() == [(status.id, "a")]


def test_a_killed_job_is_interrupted(workspace, database, direct):
    (direct / "wait").touch()

    def kill(status):
        if status.state == "running":
            unit = direct / f"hlidskjalf-{status.id}.service"
            os.killpg(int(unit.read_text()), 9)
            shutil.rmtree(direct / "system.slice" / unit.name)

    status = start(workspace, database, kill)
    assert status.state == "interrupted" and "stopped from outside" in status.reason


def test_a_job_that_replaces_systemd_is_not_given_up(workspace, database, direct):
    """systemctl cannot start while its library is exchanged. Seen on Debian 13."""
    (direct / "wait").touch()
    seen = []

    def watch(status):
        seen.append(status.state)
        if len(seen) == 3:
            (direct / "wait").unlink()

    status = start(workspace, database, watch)
    assert seen[:3] == ["running"] * 3 and status.state == "done"


def test_long_output_arrives_in_parts(workspace, database, direct, monkeypatch):
    source = jobs._source().replace("OUTPUT_BYTES = 256 * 1024", "OUTPUT_BYTES = 10")
    monkeypatch.setattr(jobs, "_source", lambda: source)
    status = install(workspace, database)
    assert status.state == "done" and "libc6:amd64=1:2.0-1\nSetting up ü\n" in status.output


def test_nothing_starts_without_a_passed_check(workspace, database, direct):
    passed = cleared(PLAN, Result.WARNING)
    now = passed.checked_at
    assert passed.allows(PLAN, now), "shown with the approval"
    name = approved(workspace, database, PLAN)
    for refused in (
        cleared(PLAN, Result.BLOCKED),
        cleared(PLAN, plan="1" * 32),
        cleared(PLAN, host="b"),
        cleared(PLAN, checks=[]),
        cleared(PLAN, checks=cleared(PLAN).checks[1:]),
        cleared(PLAN, checked_at=now - dt.timedelta(minutes=20)),
        cleared(PLAN, checked_at=now + dt.timedelta(minutes=5)),
    ):
        with pytest.raises(ChangeError):
            jobs.run(workspace, database, name, "a", refused, lambda _: None)
    assert database.open_jobs() == [] and not (direct / "apt.log").exists()


@pytest.mark.parametrize(
    ("offer", "code", "reason"),
    [
        ("Inst libc6 [1:1.0] (1:3.0-1 Debian:13/stable [amd64])\n", 0, "changed: libc6"),
        (
            "Inst libc6 [1:1.0] (1:2.0-1 Debian:13/stable [amd64])\n"
            "Inst more (1 Debian:13/stable [all])\n",
            0,
            "changed: more",
        ),
        ("", 0, "changed: libc6"),
        ("E: Version '1:2.0-1' for 'libc6' was not found\n", 100, "was not found"),
    ],
)
def test_an_outdated_plan_changes_nothing(workspace, database, direct, offer, code, reason):
    (direct / "offer").write_text(offer)
    (direct / "offer-code").write_text(str(code))
    status = install(workspace, database)
    assert status.state == "outdated" and status.finished and reason in status.reason
    assert not (direct / "apt.log").exists() and database.open_jobs() == []


def test_a_full_disk_prevents_the_start(workspace, database, direct, monkeypatch, tmp_path):
    source = jobs._source().replace(
        "def _write(folder, name, text, mode=0o600):",
        "def _write(folder, name, text, mode=0o600):\n"
        "    if name == 'reserve': raise OSError(28, 'No space')",
    )
    monkeypatch.setattr(jobs, "_source", lambda: source)
    status = install(workspace, database)
    assert status.state == "not_started" and "No space" in status.reason
    assert not (direct / "apt.log").exists() and not list((tmp_path / "base/jobs").iterdir())


def test_without_systemd_nothing_happens(workspace, database, direct, tmp_path):
    (direct / "no-systemd").touch()
    status = install(workspace, database)
    assert status.state == "unsupported" and "bus" in status.reason
    assert not (direct / "apt.log").exists() and not list((tmp_path / "base/jobs").iterdir())


@pytest.mark.parametrize(
    ("answer", "state"),
    [
        ({"rc": 1, "stderr": "sudo: a password is required", "msg": "non-zero"}, "denied"),
        ({"rc": jobs.NO_ROOT, "msg": "non-zero"}, "denied"),
        ({"rc": jobs.NO_PYTHON, "msg": "non-zero"}, "unsupported"),
        ({"unreachable": True, "msg": "Connection timed out"}, "unreachable"),
        ({"rc": 1, "stdout": worker.MARKER + "{", "msg": ""}, "unreachable"),
        ({"rc": 0, "stdout": f'Welcome\n{worker.MARKER}{{"state": "ok"}}\nbye'}, "ok"),
    ],
)
def test_answers(answer, state):
    assert jobs._read(answer)["state"] == state


# --- the worker itself --------------------------------------------------------


def request(**more):
    change = {"action": "upgrade", "name": "a", "arch": "all", "old": "1", "new": "2"}
    change |= more.pop("change", {})
    job = {"action": "update", "manager": "apt", "scope": "all", "names": [], "exclude": []}
    job["removals"] = False
    return job | {"changes": [change]} | more


@pytest.mark.parametrize(
    "more",
    [
        {"action": "shell"},
        {"manager": "pip"},
        {"scope": "everything"},
        {"scope": "packages"},
        {"names": ["a"]},
        {"scope": "packages", "names": ["--force"]},
        {"removals": "yes"},
        {"exclude": ["--setopt=x"]},
        {"exclude": "a"},
        {"changes": []},
        {"change": {"action": "purge"}},
        {"change": {"name": "-oX=y"}},
        {"change": {"name": "a b"}},
        {"change": {"new": "1;id"}},
        {"change": {"new": "1\n"}},
        {"change": {"arch": None}},
        {"change": {"action": "remove", "old": ""}},
    ],
)
def test_only_known_actions_with_plain_values(more):
    worker.check(request())
    with pytest.raises(worker.Refused) as refused:
        worker.check(request(**more))
    assert refused.value.answer["state"] == "invalid"


@pytest.mark.parametrize("name", ["../../etc", "", None, JOB + "\n", "A" * 32])
def test_job_names_stay_inside_the_folder(name):
    with pytest.raises(worker.Refused):
        worker._folder(name)


def test_root_is_required(monkeypatch):
    monkeypatch.setattr(worker.os, "geteuid", lambda: 1000)
    assert worker.answer({"command": "list"})["state"] == "denied"


def test_dnf_verifies_what_it_cannot_name(monkeypatch):
    versions = {"a": ["0:1-1"], "a.x86_64": ["0:1-1"], "new": [], "new.noarch": []}
    called = []
    monkeypatch.setattr(worker, "_rpm_versions", lambda name: versions[name])

    def call(command, output):
        called.append(command)
        versions["a.x86_64"] = ["0:1-1", "0:2-1"]
        return 0

    monkeypatch.setattr(worker, "_call", call)
    changes = [
        worker._change("upgrade", "a", "x86_64", "0:1-1", "0:2-1", ""),
        worker._change("install", "new", "noarch", "", "0:1-1", ""),
    ]
    result = worker.dnf(changes, None)
    assert called[0][2:] == ["--assumeyes", "upgrade", "a-0:2-1.x86_64"]
    assert result["state"] == "failed" and result["missing"] == ["new.noarch"]


def test_only_one_place_in_the_app_starts_changes():
    """An approval is given in one function, and only the approval dialog leads there."""
    root = Path(__file__).resolve().parents[3] / "packages"
    texts = {file.name: file.read_text() for file in (root / "app/src").rglob("*.py")}
    assert len(texts) > 5
    counts = {
        "approval.approve(": ["changer.py"],
        "rollout.run(": ["changer.py"],
        "changer.start(": ["window.py"],
        "jobs.run(": [],
    }
    for call, files in counts.items():
        found = [name for name, text in texts.items() for _ in range(text.count(call))]
        assert found == files, call
    dialog = texts["window.py"].split("def _ask_approval")[1].split("    def ")[0]
    assert dialog.index("dialog.exec()") < dialog.index("changer.start(")


def test_plans_wait_until_they_are_started_or_too_old(database):
    def add(name, host, hours, **values):
        plan = make_plan(**values).model_copy(
            update={
                "id": name,
                "host": host,
                "created_at": dt.datetime.now(dt.UTC) - dt.timedelta(hours=hours),
            }
        )
        database.add_plan(plan.id, host, plan.created_at, plan.model_dump(mode="json"))

    add("old", "a", 25)
    add("first", "b", 3)
    add("second", "c", 2)
    add("newer", "b", 1)
    assert [plan.id for plan in plans.pending(database)] == ["second", "newer"]
    now = dt.datetime.now(dt.UTC)
    database.add_job("job", "b", now, {"plan": "newer"}, "approval")
    assert [plan.id for plan in plans.pending(database)] == ["second"], "not the one before it"
