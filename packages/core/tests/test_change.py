# SPDX-License-Identifier: Apache-2.0
"""Jobs with the real worker. Only systemd and the package managers are replaced.

Most tests start the launcher directly, because Ansible takes seconds for every question.
"""

import json
import os
import subprocess
import threading
from pathlib import Path

import pytest
from hlidskjalf_core.change import jobs, worker
from hlidskjalf_core.change.jobs import Package
from hlidskjalf_core.storage import Database

PROGRAMS = {
    "id": "echo 0",
    # Like systemd: starts the job apart from the caller and knows whether it runs.
    "systemd-run": """[ -e $FAKE/no-systemd ] && { echo "Failed to connect to bus" >&2; exit 1; }
echo "$@" >> $FAKE/systemd-run.log
while [ "$1" != --unit ]; do shift; done; unit=$2
while [ "${1#/}" = "$1" ]; do shift; done
setsid "$@" >/dev/null 2>&1 </dev/null &
echo $! > $FAKE/$unit""",
    "systemctl": """pid=$(cat $FAKE/$2 2>/dev/null) && kill -0 $pid 2>/dev/null \\
&& [ "$(cut -d' ' -f3 /proc/$pid/stat)" != Z ] && echo active || echo inactive""",
    "apt-get": """echo "$@" >> $FAKE/apt.log; echo "Setting up ü"
while [ -e $FAKE/wait ]; do sleep 0.1; done
[ -e $FAKE/broken ] && { echo "E: broken"; exit 100; }
[ -e $FAKE/skips ] && exit 0
for a in "$@"; do case $a in -*|Dpkg*|DPkg*|install) ;; *=*) echo "${a#*=}" > "$FAKE/v-${a%%=*}";;
esac; done""",
    "apt-mark": 'echo "$@" >> $FAKE/mark.log; [ $1 = showauto ] && cat $FAKE/auto 2>/dev/null',
    "dpkg-query": 'cat "$FAKE/v-$4" 2>/dev/null | sed "s/^/installed /"',
}
JOB = "0" * 32


@pytest.fixture
def server(workspace, tmp_path, monkeypatch):
    fake = tmp_path / "fake"
    fake.mkdir()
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

    def ask(workspace, host, request, credentials):
        script = jobs.launcher(request)
        done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
        return jobs._read({"rc": done.returncode, "stdout": done.stdout, "stderr": done.stderr})

    monkeypatch.setattr(jobs, "_ask", ask)
    return server


@pytest.fixture
def database(tmp_path):
    with Database(tmp_path / "test.sqlite") as database:
        yield database


def install(workspace, database, seen=None, **options):
    package = Package("libc6", "1:2.0-1", "amd64")
    on_status = seen.append if seen is not None else lambda _: None
    return jobs.run(workspace, database, "a", "apt", [package], on_status, **options)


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
    ("marker", "code", "reason"), [("broken", 100, ""), ("skips", 0, "requested version")]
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

    status = jobs.run(
        workspace, database, "a", "apt", [Package("x", "2", "all")], gone, cancel=cancel
    )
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

    def ask(workspace, host, request, credentials):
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
    database.add_job(JOB, "a", jobs.dt.datetime.now(jobs.dt.UTC), {})
    (status,) = jobs.resume(workspace, database, lambda _: None)
    assert status.state == "not_started"
    database.add_job("1" * 32, "a", jobs.dt.datetime.now(jobs.dt.UTC), {})
    database.mark_job_seen("1" * 32)
    (status,) = jobs.resume(workspace, database, lambda _: None)
    assert status.state == "lost"


@pytest.mark.parametrize("answer", ["denied", "locked", "busy", "unsupported"])
def test_a_refused_question_does_not_end_the_job(workspace, database, direct, monkeypatch, answer):
    real, count = jobs._ask, []

    def ask(workspace, host, request, credentials):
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

    status = jobs.run(workspace, database, "a", "apt", [Package("x", "2", "all")], watch)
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

    status = jobs.run(workspace, database, "a", "apt", [Package("x", "2", "all")], kill)
    assert status.state == "interrupted" and "stopped from outside" in status.reason


def test_long_output_arrives_in_parts(workspace, database, direct, monkeypatch):
    source = jobs._source().replace("OUTPUT_BYTES = 256 * 1024", "OUTPUT_BYTES = 10")
    monkeypatch.setattr(jobs, "_source", lambda: source)
    status = install(workspace, database)
    assert status.state == "done" and "libc6:amd64=1:2.0-1\nSetting up ü\n" in status.output


def test_a_full_disk_prevents_the_start(workspace, database, direct, monkeypatch, tmp_path):
    source = jobs._source().replace(
        "def _write(folder, name, text):",
        "def _write(folder, name, text):\n    if name == 'reserve': raise OSError(28, 'No space')",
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


@pytest.mark.parametrize(
    "job",
    [
        {"action": "shell", "packages": [{"name": "a", "version": "1", "arch": "all"}]},
        {"action": "apt", "packages": []},
        {"action": "apt", "packages": [{"name": "-oX=y", "version": "1", "arch": "all"}]},
        {"action": "apt", "packages": [{"name": "a b", "version": "1", "arch": "all"}]},
        {"action": "apt", "packages": [{"name": "a", "version": "1;id", "arch": "all"}]},
        {"action": "apt", "packages": [{"name": "a", "version": "1\n", "arch": "all"}]},
        {"action": "dnf", "packages": [{"name": "a", "version": "1"}]},
    ],
)
def test_only_known_actions_with_plain_values(job):
    with pytest.raises(worker.Refused) as refused:
        worker.check(job)
    assert refused.value.answer["state"] == "invalid"


@pytest.mark.parametrize("name", ["../../etc", "", None, JOB + "\n", "A" * 32])
def test_job_names_stay_inside_the_folder(name):
    with pytest.raises(worker.Refused):
        worker._folder(name)


def test_root_is_required(monkeypatch):
    monkeypatch.setattr(worker.os, "geteuid", lambda: 1000)
    assert worker.answer({"command": "list"})["state"] == "denied"


def test_dnf_verifies_what_it_cannot_name(monkeypatch, tmp_path):
    versions = {"a.x86_64": ["0:1-1"], "new.noarch": []}
    called = []
    monkeypatch.setattr(worker, "_rpm_versions", lambda name: versions[name])

    def call(command, output):
        called.append(command)
        versions["a.x86_64"] = ["0:1-1", "0:2-1"]
        return 0

    monkeypatch.setattr(worker, "_call", call)
    packages = [
        {"name": "a", "version": "0:2-1", "arch": "x86_64"},
        {"name": "new", "version": "0:1-1", "arch": "noarch"},
    ]
    result = worker.dnf({"packages": packages}, None)
    assert called == [["dnf", "--assumeyes", "upgrade", "a-0:2-1.x86_64"]]
    assert result["state"] == "failed" and result["missing"] == ["new.noarch"]


def test_the_app_cannot_start_jobs_yet():
    """Changes need an approval, which does not exist yet. See docs/plan-schritt-2.md."""
    root = Path(__file__).resolve().parents[3] / "packages"
    files = [*(root / "app/src").rglob("*.py"), *(root / "core/src").rglob("*.py")]
    users = [
        file.name
        for file in files
        if "change" not in file.parts and "hlidskjalf_core.change" in file.read_text()
    ]
    assert files and users == []
