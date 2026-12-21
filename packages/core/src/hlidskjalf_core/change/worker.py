# SPDX-License-Identifier: Apache-2.0
"""Carries out one job on a server, independent of the connection to it.

Sent by jobs.py, needs Python 3.6 and nothing else. `start` puts the job into
a systemd unit of its own. Closing the connection or the app does not stop it,
because an interrupted package manager can leave a broken system behind.

A job may only contain the actions listed in ACTIONS. There is deliberately no
action for arbitrary commands.

Everything is kept in /var/lib/hlidskjalf/jobs/ID until the app has fetched the
result. It has to survive a reboot.
"""

import base64
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zlib

BASE = "/var/lib/hlidskjalf"
SYSTEMD = "/run/systemd/system"
MARKER = "HLIDSKJALF-ANSWER "
FINAL = ("done", "failed", "interrupted")
OUTPUT_BYTES = 256 * 1024
LOCK_SECONDS = 40
# How long a shutdown of the server waits for a job.
STOP_SECONDS = 900
RESERVE_BYTES = 64 * 1024

_ID = re.compile(r"[0-9a-f]{32}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~^_-]*\Z")

ENVIRONMENT = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "APT_LISTCHANGES_FRONTEND": "none",
}


class Refused(Exception):
    """The request cannot be fulfilled, and nothing has been changed."""

    def __init__(self, state, reason="", **more):
        super().__init__(reason)
        self.answer = dict(more, state=state, reason=reason)


# --- requests -----------------------------------------------------------------


def answer(request):
    try:
        if os.geteuid() != 0:
            raise Refused("denied", "root is required")
        command = {"start": start, "status": status, "list": listing, "forget": forget}
        return command[request["command"]](request)
    except Refused as refused:
        return refused.answer


def start(request):
    job = request["job"]
    folder = _folder(job["id"])
    check(job)
    if not os.path.isdir(SYSTEMD):
        raise Refused("unsupported", "systemd is not running")
    with Lock():
        if os.path.exists(os.path.join(folder, "state.json")):
            return _status(job["id"], 0)  # sent twice, because the first answer got lost
        for other in _jobs():
            if _status(other, None)["state"] not in FINAL:
                raise Refused("busy", "another job is running", job=other)
        try:
            os.makedirs(folder, 0o700)
            _write(folder, "job.json", json.dumps(job))
            _write(folder, "worker.py", request["source"])
            _write(folder, "output", "")
            # Given back at the end, so that the result fits on a disk the job has filled.
            _write(folder, "reserve", "x" * RESERVE_BYTES)
            _save(folder, {"state": "running", "started_at": _now(), "boot": _boot()})
        except OSError as exc:
            shutil.rmtree(folder, ignore_errors=True)
            raise Refused("not_started", str(exc))
        done = subprocess.run(
            [
                *("systemd-run", "--quiet", "--collect", "--unit", _unit(job["id"])),
                "--description=Hlidskjalf: changes approved in the app",
                # Being told to stop, for example by a shutdown, must not kill the package
                # manager. SIGCONT does nothing, so systemd waits for the end.
                *("-p", "KillSignal=SIGCONT", "-p", "TimeoutStopSec=%d" % STOP_SECONDS),
                *(sys.executable, os.path.join(folder, "worker.py"), "run", folder),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if done.returncode != 0 and not _active(job["id"]):
            shutil.rmtree(folder)
            raise Refused("unsupported", done.stdout.decode("utf-8", "replace").strip()[-500:])
        return _status(job["id"], 0)


def status(request):
    with Lock():
        return _status(request["id"], request.get("offset", 0))


def listing(request):
    with Lock():
        return {"state": "ok", "jobs": {name: _status(name, None) for name in _jobs()}}


def forget(request):
    folder = _folder(request["id"])
    with Lock():
        if os.path.isdir(folder):
            if _status(request["id"], None)["state"] not in FINAL:
                raise Refused("busy", "the job is still running", job=request["id"])
            shutil.rmtree(folder)
    return {"state": "ok"}


def _status(name, offset):
    """The state, and the output from `offset` on unless it is None."""
    folder = _folder(name)
    if not os.path.isdir(folder):
        return {"state": "unknown", "reason": "there is no such job"}
    active = _active(name)  # asked first: a job that ends right now has saved its result
    try:
        with open(os.path.join(folder, "state.json")) as file:
            state = json.load(file)
    except (OSError, ValueError) as exc:
        state = {"state": "interrupted", "reason": "unreadable state: %s" % exc}
    if state["state"] not in FINAL and not active:
        rebooted = state.get("boot") != _boot()
        reason = "the server was restarted" if rebooted else "the job was stopped from outside"
        state.update(state="interrupted", reason=reason, finished_at=_now())
        _save(folder, state)
    if offset is not None:
        with open(os.path.join(folder, "output"), "rb") as file:
            file.seek(offset)
            data = file.read(OUTPUT_BYTES)
            state["more"] = bool(file.read(1))
        state["output"] = base64.b64encode(zlib.compress(data)).decode()
        state["offset"] = offset + len(data)
    return state


class Lock:
    """Only one request at a time looks at the jobs or changes them."""

    def __enter__(self):
        if os.path.islink(BASE):
            raise Refused("unsupported", "%s is a link" % BASE)
        os.makedirs(os.path.join(BASE, "jobs"), 0o700, exist_ok=True)
        os.chmod(BASE, 0o700)
        self.file = open(os.path.join(BASE, "lock"), "w")
        end = time.time() + LOCK_SECONDS
        while True:
            try:
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > end:
                    self.file.close()
                    raise Refused("locked", "another request is being processed")
                time.sleep(0.2)

    def __exit__(self, *_):
        self.file.close()


def _folder(name):
    if not isinstance(name, str) or not _ID.match(name):
        raise Refused("invalid", "invalid job")
    return os.path.join(BASE, "jobs", name)


def _jobs():
    return sorted(name for name in os.listdir(os.path.join(BASE, "jobs")) if _ID.match(name))


def _unit(name):
    return "hlidskjalf-%s.service" % name


def _active(name):
    done = subprocess.run(
        ["systemctl", "is-active", _unit(name)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return done.stdout.strip() in (b"active", b"activating", b"deactivating", b"reloading")


def _boot():
    with open("/proc/sys/kernel/random/boot_id") as file:
        return file.read().strip()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _write(folder, name, text):
    """All or nothing, so that a full disk or a crash never leaves half a file."""
    path = os.path.join(folder, name)
    with open(path + ".new", "w", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    os.rename(path + ".new", path)


def _save(folder, state):
    _write(folder, "state.json", json.dumps(state))


# --- the job itself -----------------------------------------------------------


def check(job):
    """Refuse everything that is not one of the known actions with plain values."""
    if job.get("action") not in ACTIONS:
        raise Refused("invalid", "unknown action")
    if not job.get("packages"):
        raise Refused("invalid", "no packages")
    for package in job["packages"]:
        for key, pattern in (("name", _NAME), ("version", _VERSION), ("arch", _NAME)):
            if not isinstance(package.get(key), str) or not pattern.match(package[key]):
                raise Refused("invalid", "invalid %s of a package" % key)


def run(folder):
    """Runs inside the unit. The result is saved whatever happens."""
    with open(os.path.join(folder, "job.json"), encoding="utf-8") as file:
        job = json.load(file)
    with open(os.path.join(folder, "state.json"), encoding="utf-8") as file:
        state = json.load(file)
    try:
        check(job)
        with open(os.path.join(folder, "output"), "ab", 0) as output:
            state.update(ACTIONS[job["action"]](job, output))
    except Exception as exc:
        state.update(state="failed", reason="%s: %s" % (type(exc).__name__, exc))
    state["finished_at"] = _now()
    os.unlink(os.path.join(folder, "reserve"))
    _save(folder, state)


def apt(job, output):
    packages = job["packages"]
    names = ["%s:%s" % (entry["name"], entry["arch"]) for entry in packages]
    # apt remembers which packages were only installed as dependencies. Naming
    # them here would change that, and they would never be cleaned up again.
    automatic = [name for name in names if not _dpkg_version(name)]
    automatic += _lines(["apt-mark", "showauto"] + names)
    code = _call(
        [
            *("apt-get", "install", "--yes", "--no-remove"),
            # Changed configuration files are kept.
            *("-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"),
            *("-o", "DPkg::Lock::Timeout=120"),
            *("%s=%s" % (name, entry["version"]) for name, entry in zip(names, packages)),
        ],
        output,
    )
    installed = [name for name in automatic if _dpkg_version(name)]
    if installed:
        _call(["apt-mark", "auto"] + sorted(set(installed)), output)
    versions = {name: [_dpkg_version(name)] for name in names}
    return _result(code, zip(names, packages), versions)


def dnf(job, output):
    packages = job["packages"]
    names = ["%s.%s" % (entry["name"], entry["arch"]) for entry in packages]
    # New dependencies cannot be named with "upgrade". They are only verified.
    known = [entry for name, entry in zip(names, packages) if _rpm_versions(name)]
    if not known:
        return {"state": "failed", "reason": "none of the packages is installed"}
    code = _call(
        ["dnf", "--assumeyes", "upgrade"]
        + ["%s-%s.%s" % (entry["name"], entry["version"], entry["arch"]) for entry in known],
        output,
    )
    return _result(code, zip(names, packages), {name: _rpm_versions(name) for name in names})


def _result(code, wanted, versions):
    """The exit code alone is not enough: dnf skips unknown versions and reports success."""
    missing = [name for name, entry in wanted if entry["version"] not in versions[name]]
    if code != 0:
        return {"state": "failed", "exit_code": code, "reason": "", "missing": missing}
    if missing:
        return {
            "state": "failed",
            "exit_code": 0,
            "reason": "not in the requested version: %s" % ", ".join(missing[:20]),
            "missing": missing,
        }
    return {"state": "done", "exit_code": 0}


def _dpkg_version(name):
    lines = _lines(["dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}\\n", name])
    found = [line.split(" ", 1)[1] for line in lines if line.startswith("installed ")]
    return found[0] if found else ""


def _rpm_versions(name):
    query = "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n"
    return [line for line in _lines(["rpm", "-q", "--qf", query, name]) if " " not in line]


def _call(command, output):
    output.write(("$ %s\n" % " ".join(command)).encode())
    return subprocess.run(
        command, env=ENVIRONMENT, stdin=subprocess.DEVNULL, stdout=output, stderr=output
    ).returncode


def _lines(command):
    done = subprocess.run(
        command,
        env=ENVIRONMENT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return done.stdout.decode("utf-8", "replace").splitlines()


ACTIONS = {"apt": apt, "dnf": dnf}


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"]:
        run(sys.argv[2])
    else:
        # REQUEST and SOURCE are put in front by jobs.py.
        REQUEST["source"] = SOURCE  # noqa: F821
        print(MARKER + json.dumps(answer(REQUEST)))  # noqa: F821
