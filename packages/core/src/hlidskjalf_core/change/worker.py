# SPDX-License-Identifier: Apache-2.0
"""Carries out one job on a server, independent of the connection to it.

Sent by jobs.py, needs Python 3.6 and nothing else. `start` puts the job into
a systemd unit of its own. Closing the connection or the app does not stop it,
because an interrupted package manager can leave a broken system behind.

A job can only update packages to versions it names, or block kernel modules and
undo that. There is deliberately no action for arbitrary commands.

`plan` works out what an update would do. It refreshes the package data, but
installs nothing. A job works it out once more and stops if the result is not
exactly what was approved.

Everything is kept in /var/lib/hlidskjalf/jobs/ID until the app has fetched the
result. It has to survive a reboot.
"""

import base64
import fcntl
import fnmatch
import glob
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
CGROUPS = "/sys/fs/cgroup"
MODPROBE = "/etc/modprobe.d"
KERNELS = "/lib/modules"
LOADED = "/proc/modules"
SYS = "/sys"
MARKER = "HLIDSKJALF-ANSWER "
# "outdated": the plan is no longer what would happen, and nothing was changed.
FINAL = ("done", "failed", "interrupted", "outdated")
OUTPUT_BYTES = 256 * 1024
LOCK_SECONDS = 40
# How long a shutdown of the server waits for a job.
STOP_SECONDS = 900
RESERVE_BYTES = 64 * 1024
REFRESH_SECONDS = 240
PREVIEW_SECONDS = 180
SCOPES = ("security", "all", "packages")

_LEFT_BEHIND = (
    *(".rpmnew", ".rpmsave", ".dpkg-dist", ".dpkg-new", ".dpkg-old"),
    *(".ucf-dist", ".ucf-new", ".ucf-old"),
)
_BOOT = re.compile(r"[0-9a-f-]{36}\Z")
_ID = re.compile(r"[0-9a-f]{32}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*\Z")
_PATTERN = re.compile(r"[A-Za-z0-9*?][A-Za-z0-9+._*?-]*\Z")
_MODULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_]*\Z")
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
        command = {
            "plan": plan,
            "check": inspect,
            "reboot": reboot,
            "unblock": undo_block,
            "start": start,
            "status": status,
            "list": listing,
            "forget": forget,
        }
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


def plan(request):
    """Refresh the package data and work out the whole transaction."""
    _check_question(request)
    with Lock():
        for name in _jobs():
            if _status(name, None)["state"] not in FINAL:
                raise Refused("busy", "another job is running", job=name)
        refresh, preview = MANAGERS[request["manager"]]
        found = {"state": "planned", "refresh_problem": ""}
        try:
            found["refresh_problem"] = refresh()
        except Impossible as exc:
            found["refresh_problem"] = str(exc)[:500]
        try:
            found.update(preview(request))
        except Impossible as exc:
            found.update(problem=str(exc)[-2000:], changes=[], skipped=[], held=[])
        return found


def inspect(request):
    """What could get in the way of an update. Changes nothing."""
    if request.get("manager") not in MANAGERS:
        raise Refused("invalid", "unknown package manager")
    modules = request.get("modules", [])
    if not all(isinstance(name, str) and _MODULE.match(name) for name in modules):
        raise Refused("invalid", "invalid name of a module")
    with Lock():
        jobs = [name for name in _jobs() if _status(name, None)["state"] not in FINAL]
    busy = _apt_busy() if request["manager"] == "apt" else _dnf_busy()
    found = {
        "state": "checked",
        "systemd": os.path.isdir(SYSTEMD),
        "jobs": jobs,
        "busy": busy,
        "space": {path: _space(path) for path in ("/", "/usr", "/var", "/boot")},
        "broken": "",
        "conflicts": "",
        "unchecked": "",
        "running": {
            "boot": _boot(),
            "system": _systemctl("is-system-running").strip(),
            "units": _units(),
            "config_files": _config_files(),
        },
        "modules": {name: _module(name) for name in modules},
    }
    if not busy and not jobs:  # half of an installation looks broken
        try:
            found.update((_apt_broken if request["manager"] == "apt" else _dnf_broken)())
        except Impossible as exc:
            found["unchecked"] = str(exc)[-500:]
    return found


def reboot(request):
    """Restart the server, unless it was restarted since `boot`. Can be asked repeatedly."""
    if request.get("manager") not in MANAGERS or not _BOOT.match(str(request.get("boot"))):
        raise Refused("invalid", "invalid request")
    with Lock():
        if _boot() != request["boot"]:
            return {"state": "rebooted", "boot": _boot()}
        if any(_status(name, None)["state"] not in FINAL for name in _jobs()):
            raise Refused("busy", "another job is running")
        busy = _apt_busy() if request["manager"] == "apt" else _dnf_busy()
        if busy:
            raise Refused("busy", "the package manager is busy: %s" % ", ".join(busy[:5]))
        if not os.path.isdir(SYSTEMD):
            raise Refused("unsupported", "systemd is not running")
        # A moment later, so that this answer still arrives.
        unit = "hlidskjalf-reboot-%s" % request["boot"][:8]
        done = subprocess.run(
            [
                *("systemd-run", "--quiet", "--collect", "--unit", unit),
                "--description=Hlidskjalf: restart approved in the app",
                *("--on-active=2", "--timer-property=AccuracySec=100ms"),
                *("systemctl", "--no-block", "reboot"),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        text = done.stdout.decode("utf-8", "replace").strip()
        # It is already there if this was asked twice, or the shutdown has begun.
        if done.returncode != 0 and not re.search("already|shutting down|destructive", text):
            raise Refused("unsupported", text[-500:])
        return {"state": "rebooting"}


def _systemctl(*arguments):
    """What systemctl prints, whatever its exit code. Empty if it does not answer."""
    try:
        done = subprocess.run(
            ["systemctl", "--no-pager"] + list(arguments),
            env=ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.decode("utf-8", "replace")


def _units():
    """Active services, sockets and timers, and all units that are broken. None if unknown."""
    properties = "Id,ActiveState,SubState,UnitFileState,NRestarts,TriggeredBy"
    found = {}
    for block in _systemctl("show", "*", "-p", properties).split("\n\n"):
        unit = dict(line.partition("=")[::2] for line in block.splitlines())
        name, active, sub = (unit.get(key, "") for key in ("Id", "ActiveState", "SubState"))
        kind = name.rpartition(".")[2]
        broken = active == "failed" or sub == "auto-restart"
        running = active == "active" and (
            kind in ("socket", "timer") or (kind == "service" and sub == "running")
        )
        # Sessions of users and our own jobs come and go.
        if not (broken or running) or name.startswith(("user@", "user-runtime-dir@", "hlidskj")):
            continue
        found[name] = {
            "broken": broken,
            "file": unit.get("UnitFileState", ""),
            "restarts": int(unit.get("NRestarts") or 0),
            "triggers": unit.get("TriggeredBy", "").split(),
        }
    return found or None


def _config_files():
    """New or replaced versions of configuration files that a package manager left behind."""
    found = {}
    for folder, _, files in os.walk("/etc"):
        for name in files:
            if name.endswith(_LEFT_BEHIND):
                path = os.path.join(folder, name)
                try:
                    found[path] = int(os.lstat(path).st_ctime)
                except OSError:
                    continue
    return found


def _space(path):
    try:
        info = os.statvfs(path)
        with open("/proc/self/mountinfo") as file:
            device = _source_of(os.path.realpath(path), file.read())
    except OSError:
        return None
    return {
        "device": device,
        "free": info.f_bavail * info.f_frsize,
        # btrfs has no fixed number and reports 0.
        "inodes": info.f_favail if info.f_files else None,
        "readonly": bool(info.f_flag & os.ST_RDONLY),
    }


def _source_of(path, mounts):
    """The disk below a path. Subvolumes of btrfs share one, but look like separate devices."""
    best, source = "", ""
    for line in mounts.splitlines():
        left, _, right = line.partition(" - ")
        mount = left.split(" ")[4]
        inside = path == mount or path.startswith(mount.rstrip("/") + "/")
        if inside and len(mount) >= len(best):  # a later mount covers an earlier one
            best = mount
            source = right.split(" ")[1]
            if not source.startswith("/"):
                source = left.split(" ")[2]
    return source


def _locked(paths):
    """The files that another process has locked. Nothing is created or kept locked."""
    found = []
    for path in paths:
        try:
            with open(path, "r+") as file:
                fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:
            continue
        except OSError:
            found.append(path)
    return found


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
    """Whether processes of the job are left, asked of the kernel.

    `systemctl` cannot answer while an update replaces systemd's own library, and
    a job must not be given up for that. Without cgroups there is no systemd.
    """
    for root in ("", "systemd", "unified"):
        try:
            path = os.path.join(CGROUPS, root, "system.slice", _unit(name), "cgroup.procs")
            with open(path) as file:
                if file.read().strip():
                    return True
        except OSError:
            continue
    return False


def _boot():
    with open("/proc/sys/kernel/random/boot_id") as file:
        return file.read().strip()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _write(folder, name, text, mode=0o600):
    """All or nothing, so that a full disk or a crash never leaves half a file."""
    path = os.path.join(folder, name)
    with open(path + ".new", "w", encoding="utf-8") as file:
        os.fchmod(file.fileno(), mode)
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    os.rename(path + ".new", path)


def _save(folder, state):
    _write(folder, "state.json", json.dumps(state))


# --- the job itself -----------------------------------------------------------


def _check_question(request):
    if request.get("manager") not in MANAGERS:
        raise Refused("invalid", "unknown package manager")
    if request.get("scope") not in SCOPES or not isinstance(request.get("removals"), bool):
        raise Refused("invalid", "invalid scope")
    names = request.get("names")
    if not isinstance(names, list) or (request["scope"] == "packages") != bool(names):
        raise Refused("invalid", "invalid names")
    for name in names:
        if not isinstance(name, str) or not _NAME.match(name):
            raise Refused("invalid", "invalid name of a package")
    exclude = request.get("exclude")
    if not isinstance(exclude, list) or not all(
        isinstance(pattern, str) and _PATTERN.match(pattern) for pattern in exclude
    ):
        raise Refused("invalid", "invalid package to exclude")


def check(job):
    """Refuse everything that is not one of the known actions with plain values."""
    if job.get("action") in ("block", "unblock"):
        _check_modules(job)
        return
    if job.get("action") != "update":
        raise Refused("invalid", "unknown action")
    _check_question(job)
    if not job.get("changes"):
        raise Refused("invalid", "no packages")
    for entry in job["changes"]:
        if entry.get("action") not in ("install", "upgrade", "remove"):
            raise Refused("invalid", "invalid change of a package")
        for key, pattern in (("name", _NAME), ("new", _VERSION), ("arch", _NAME)):
            value = entry.get("old" if key == "new" and entry["action"] == "remove" else key)
            if not isinstance(value, str) or not pattern.match(value):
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


def update(job, output):
    """Install what was approved, if that is still what would happen."""
    try:
        current = MANAGERS[job["manager"]][1](job)["changes"]
    except Impossible as exc:
        return {"state": "outdated", "reason": str(exc)[-2000:]}
    approved, now = _keys(job["changes"]), _keys(current)
    if approved != now:
        differs = sorted({key[1] for key in approved ^ now})
        return {
            "state": "outdated",
            "reason": "the plan has changed: %s" % ", ".join(differs[:20]),
        }
    if job["manager"] == "apt":
        return apt(job["changes"], output)
    return dnf(job["changes"], output, job["exclude"])


def _keys(changes):
    return {
        (e["action"], e["name"], e["arch"], e["old" if e["action"] == "remove" else "new"])
        for e in changes
    }


class Impossible(Exception):
    """The package manager cannot carry out what was asked for."""


def _settle(first, exact):
    """Naming the versions can lead to more changes, which then have to be named, too."""
    changes = first
    for _ in range(4):
        if not changes:
            return []
        again = exact(changes)
        if _keys(again) == _keys(changes):
            return again
        changes = again
    raise Impossible("the package manager gives a different answer every time")


# --- apt ----------------------------------------------------------------------

# Without the option a source that cannot be reached is only a warning.
_APT_UPDATE = ["apt-get", "-o", "APT::Update::Error-Mode=any", "update"]
_APT_CHECK = ["apt-get", "-o", "Debug::NoLocking=true", "check"]
_INST = re.compile(r"Inst ([^\s:]+)\S* (?:\[([^\]]*)\] )?\((\S+) (.*?) ?\[(\w+)\]\)")
_REMV = re.compile(r"Remv ([^\s:]+)(?::(\w+))? \[([^\]]*)\]")


def refresh_apt():
    code, text = _output(
        _APT_UPDATE, REFRESH_SECONDS
    )
    problems = [line for line in text.splitlines() if line.startswith(("E: ", "W: "))]
    return "" if code == 0 else " ".join(problems or [text.strip()])[:500]


def preview_apt(question):
    removals = question["removals"]
    upgrade = ["full-upgrade"] if removals else ["--with-new-pkgs", "upgrade"]
    offered, skipped = _simulate(upgrade)
    first = [entry for entry in offered if entry["action"] == "upgrade"]
    excluded = {entry["name"] for entry in first if _matches(entry["name"], question["exclude"])}
    if excluded:
        # Only the updates that are left. What they need is added by apt itself.
        first = [entry for entry in first if entry["name"] not in excluded]
        skipped += [{"name": name, "reason": "excluded"} for name in sorted(excluded)]
    if question["scope"] == "all":
        first = first if excluded else offered
    elif question["scope"] == "packages":
        first = [entry for entry in first if entry["name"] in question["names"]]
    elif first:
        secure = _security_updates([entry["name"] for entry in first])
        first = [entry for entry in first if entry["name"] in secure]
    changes = _settle(first, lambda known: _simulate(_apt_command(known, removals))[0])
    held = _lines(["apt-mark", "showhold"])
    for entry in skipped:
        if entry["name"] in held:
            entry["reason"] = "held"
    return dict(_apt_details(changes), changes=changes, skipped=skipped, held=held)


def _matches(name, patterns):
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _bytes(match, units):
    if not match or match.group(2) not in units:
        return None
    return int(float(match.group(1).replace(",", "")) * units[match.group(2)])


def _apt_busy():
    return _locked(
        [
            "/var/lib/dpkg/lock-frontend",
            "/var/lib/dpkg/lock",
            "/var/lib/apt/lists/lock",
            "/var/cache/apt/archives/lock",
        ]
    )


def _apt_broken():
    code, text = _output(["dpkg", "--audit"], PREVIEW_SECONDS)
    if code != 0 or text.strip() or glob.glob("/var/lib/dpkg/updates/[0-9]*"):
        return {"broken": text.strip()[:1000] or "dpkg was interrupted"}
    code, text = _output(_APT_CHECK, PREVIEW_SECONDS)
    problems = [line for line in text.splitlines() if line.startswith(("E: ", " "))]
    return {"broken": "" if code == 0 else " ".join(problems or [text.strip()])[:1000]}


def _apt_command(changes, removals):
    command = ["install"]
    if not removals:
        command.append("--no-remove")
    return command + [
        "%s=%s" % (_apt_name(entry), entry["new"])
        for entry in changes
        if entry["action"] != "remove"
    ]


def _apt_name(entry):
    return "%s:%s" % (entry["name"], entry["arch"])


def _simulate(command):
    code, text = _output(["apt-get", "--simulate"] + command, PREVIEW_SECONDS)
    if code != 0:
        raise Impossible(text.split("Reading state information...", 1)[-1].strip())
    changes, skipped, reason = [], [], ""
    for line in text.splitlines():
        if line.startswith("Inst "):
            match = _INST.match(line)
            if not match:
                raise Impossible("unknown line: %s" % line)
            name, old, new, origin, arch = match.groups()
            changes.append(
                _change("upgrade" if old else "install", name, arch, old or "", new, origin)
            )
        elif line.startswith("Remv "):
            match = _REMV.match(line)
            if not match:
                raise Impossible("unknown line: %s" % line)
            name, arch, old = match.groups()
            changes.append(_change("remove", name, arch or _dpkg_arch(name), old, "", ""))
        elif not line.startswith(" "):
            reason = "kept_back" if "have been kept back" in line else ""
            reason = "phased" if "due to phasing" in line else reason
        elif reason:
            skipped += [
                {"name": name.split(":")[0], "reason": reason} for name in line.split()
            ]
    return changes, skipped


def _change(action, name, arch, old, new, origin):
    return {
        "action": action,
        "name": name,
        "arch": arch,
        "old": old,
        "new": new,
        "origin": origin,
        "source": "",
    }


def _security_updates(names):
    """Packages with any newer version from a security source.

    Going by the newest version alone would miss packages for which a later
    ordinary update already contains the fix.
    """
    found, name, newer = set(), "", False
    for line in _lines(["apt-cache", "policy"] + sorted(set(names))):
        if line and not line.startswith(" "):
            name, newer = line.split(":")[0], False
        elif line.strip() == "Version table:":
            newer = True
        elif line.startswith(" ***"):
            newer = False  # the installed version, older ones follow
        elif newer and re.search(r"-security/", line):
            found.add(name)
    return found


def _apt_details(changes):
    """Fill in the source packages, which the vulnerability data is about. Returns the sizes."""
    wanted = [
        entry["name"] + (":" + entry["arch"] if entry["arch"] != "all" else "") + "=" + entry["new"]
        for entry in changes
        if entry["new"]
    ]
    known, fields = {}, {}
    for line in (_lines(["apt-cache", "show"] + wanted) if wanted else []) + [""]:
        if line.strip():
            key, _, value = line.partition(": ")
            fields[key] = value
            continue
        if "Package" in fields:
            known[fields["Package"], fields.get("Version")] = fields
        fields = {}
    download = extra = 0
    try:
        for entry in changes:
            if entry["old"]:
                name = _apt_name(entry)
                size = _lines(["dpkg-query", "-W", "-f", "${Installed-Size}\\n", name])
                extra -= int(size[0]) * 1024
            if entry["new"]:
                found = known[entry["name"], entry["new"]]
                download += int(found["Size"])
                extra += int(found.get("Installed-Size", 0)) * 1024
    except (KeyError, ValueError, IndexError):
        download = extra = None
    for entry in changes:
        if entry["new"]:
            found = known.get((entry["name"], entry["new"]), {})
            entry["source"] = found.get("Source") or entry["name"]
    return {"download": download, "extra": None if extra is None else max(extra, 0)}


def apt(changes, output):
    packages = [entry for entry in changes if entry["action"] != "remove"]
    names = [_apt_name(entry) for entry in packages]
    # apt remembers which packages were only installed as dependencies. Naming
    # them here would change that, and they would never be cleaned up again.
    automatic = [name for name in names if not _dpkg_version(name)]
    automatic += _lines(["apt-mark", "showauto"] + names)
    code = _call(
        [
            *("apt-get", "--yes"),
            # Changed configuration files are kept.
            *("-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"),
            *("-o", "DPkg::Lock::Timeout=120"),
            *_apt_command(changes, any(entry["action"] == "remove" for entry in changes)),
        ],
        output,
    )
    installed = [name for name in automatic if _dpkg_version(name)]
    if installed:
        _call(["apt-mark", "auto"] + sorted(set(installed)), output)
    return _result(code, changes, lambda entry: [_dpkg_version(_apt_name(entry))])


# --- dnf ----------------------------------------------------------------------

# The package data must not be replaced between the comparison and the installation.
_DNF = ["dnf", "--setopt=*.metadata_expire=-1"]
# With "test" dnf cannot install anything, whatever it asks or its configuration says.
_DNF_ONLY_LOOK = ["--assumeno", "--setopt=tsflags=test"]
_SECTIONS = {
    "Installing": "install",
    "Installing dependencies": "install",
    "Installing weak dependencies": "install",
    "Installing group/module packages": "install",
    "Upgrading": "upgrade",
    "Removing": "remove",
    "Removing dependent packages": "remove",
    "Removing unused dependencies": "remove",
}


def refresh_dnf():
    code, text = _output(["dnf", "--refresh", "makecache"], REFRESH_SECONDS)
    # A source that may be skipped is no error for dnf.
    problems = [
        line
        for line in text.splitlines()
        if re.match(r"(Error|Failed|Ignoring|>>> |\s*- (Curl|Status)|Warning)", line)
    ]
    return "" if code == 0 and not problems else " ".join(problems or [text.strip()])[:500]


def preview_dnf(question):
    command = ["upgrade"] + _dnf_exclude(question["exclude"])
    if question["scope"] == "security":
        command.append("--security")
    first, skipped, sizes = _dnf_preview(command + question["names"])
    texts = [sizes]

    def exact(known):
        found, _, texts[0] = _dnf_preview(_dnf_command(known, question["exclude"]))
        return found

    changes = _settle(first, exact)
    _dnf_sources(changes)
    if question["exclude"]:  # dnf does not mention them
        names = _lines(_DNF + ["--quiet", "repoquery", "--upgrades", "--qf", "%{name}\\n"])
        skipped += [
            {"name": name, "reason": "excluded"}
            for name in sorted(set(names))
            if name and _matches(name, question["exclude"])
        ]
    return dict(texts[0], changes=changes, skipped=skipped, held=_dnf_held())


def _dnf_exclude(patterns):
    return ["--exclude=%s" % pattern for pattern in patterns]


def _dnf_sizes(text):
    """dnf 4 only tells the download. Twice as much is an estimate for the installation."""
    units = {"B": 1, "k": 1024, "M": 1024**2, "G": 1024**3}
    units.update({"KiB": 1024, "MiB": 1024**2, "GiB": 1024**3})
    number = r"([\d.,]+) +(\w+)"
    download = _bytes(re.search(r"Need to download " + number, text), units)
    if download is not None:  # dnf 5
        extra = _bytes(re.search(number + r" extra will be used", text), units)
        return {"download": download, "extra": 0 if " will be freed" in text else extra}
    download = _bytes(re.search(r"^Total download size: " + number, text, re.M), units)
    total = _bytes(re.search(r"^Total size: " + number, text, re.M), units)
    if download is None and total is not None:
        download = 0  # everything is there already
    size = total if total is not None else download
    return {"download": download, "extra": None if size is None else 2 * size}


def _dnf_busy():
    busy = _locked(
        [
            "/usr/lib/sysimage/rpm/.rpm.lock",
            "/var/lib/rpm/.rpm.lock",
            "/run/dnf/rpmtransaction.lock",
        ]
    )
    for path in glob.glob("/var/cache/dnf/*.pid") + glob.glob("/var/lib/dnf/*.pid"):
        try:
            with open(path) as file:
                if os.path.isdir("/proc/%d" % int(file.read())):
                    busy.append(path)
        except (OSError, ValueError):
            pass
    # dnf 5 locks nothing while it downloads.
    for path in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(path) as file:
                if file.read().strip() in ("dnf", "dnf5"):
                    busy.append("process %s" % path.split("/")[2])
        except OSError:
            pass
    return busy


def _dnf_broken():
    """Two versions of a package are what an interrupted installation leaves behind."""
    found = {}
    for key, option in (("broken", "--duplicates"), ("conflicts", "--dependencies")):
        code, text = _output(["dnf", "--quiet", "--cacheonly", "check", option], PREVIEW_SECONDS)
        found[key] = "" if code == 0 else text.strip()[:1000] or "dnf check failed"
    return found


def _rpm_spec(entry):
    return "%s-%s.%s" % (entry["name"], entry["new"], entry["arch"])


def _dnf_command(changes, exclude=()):
    # New dependencies cannot be named with "upgrade". They are only verified.
    known = [
        entry for entry in changes if entry["action"] != "remove" and _rpm_versions(entry["name"])
    ]
    if not known:
        raise Impossible("none of the packages is installed")
    return ["upgrade"] + _dnf_exclude(exclude) + [_rpm_spec(entry) for entry in known]


def _dnf_preview(command):
    code, text = _output(_DNF + _DNF_ONLY_LOOK + command, PREVIEW_SECONDS)
    if not re.search(r"^Transaction Summary:?$", text, re.M):
        if code == 0:
            return [], [], {}  # nothing to do
        raise Impossible(text.strip())
    return read_dnf(text) + (_dnf_sizes(text),)


def read_dnf(text):
    """The table of dnf 4 and 5. Long names are wrapped, so words count and not lines.

    Anything unknown is an error. A change that is not understood must not be left out.
    """
    changes, skipped, action, words = [], [], None, []
    counted = {"install": 0, "upgrade": 0, "remove": 0}
    table, _, summary = text.rpartition("Transaction Summary")
    body = re.split(r"^ ?Package +Arch.*\n(?:=+\n)?", table, maxsplit=1, flags=re.M)
    if len(body) != 2:
        raise Impossible("the answer of dnf has no table")
    for line in body[1].splitlines():
        if not line.strip() or set(line) == {"="}:
            continue
        if not line.startswith(" "):
            title = line.strip().rstrip(":")
            if words:
                raise Impossible("incomplete entry: %s" % " ".join(words))
            action = "skip" if title.startswith("Skipping") else _SECTIONS.get(title)
            if action is None and not title.startswith(("(", "or part")):
                raise Impossible("unknown change: %s" % line)
            continue
        words += line.split()
        if words[0] == "replacing":
            old = _replaced(words)
            if old is None:
                continue
            last = changes[-1]
            if old["name"] != last["name"]:
                changes.insert(-1, old)  # replaced by a package with another name
            else:
                last["old"] = old["old"]
            words = []
        elif len(words) == 6 and action:
            name, arch, version, origin = words[:4]
            version = version if ":" in version else "0:" + version
            if action == "skip":
                skipped.append({"name": name, "reason": "kept_back"})
            elif action == "remove":
                changes.append(_change(action, name, arch, version, "", ""))
            else:
                changes.append(_change(action, name, arch, "", version, origin))
            if action != "skip":
                counted[action] += 1
            words = []
    if words:
        raise Impossible("incomplete entry: %s" % " ".join(words))
    for title, key in (("Install", "install"), ("Upgrad", "upgrade"), ("Remov", "remove")):
        found = re.search(r"^ ?%s(?:e|ing)?:? +(\d+) +[Pp]ackage" % title, summary, re.M)
        if (int(found.group(1)) if found else 0) != counted[key]:
            raise Impossible("the answer of dnf was not understood")
    if re.search(r"^ ?(Downgrad|Reinstall)", summary, re.M):
        raise Impossible("dnf would install an older version")
    for entry in changes:
        if entry["action"] == "upgrade" and not entry["old"]:
            versions = _rpm_versions("%s.%s" % (entry["name"], entry["arch"]))
            entry["old"] = (versions or _rpm_versions(entry["name"]) or [""])[-1]
    return changes, skipped


def _replaced(words):
    """dnf 4: replacing NAME.ARCH VERSION. dnf 5: replacing NAME ARCH VERSION REPO SIZE UNIT."""
    if len(words) == 3 and re.search(r"\d-", words[2]) and "." in words[1]:
        name, _, arch = words[1].rpartition(".")
        version = words[2]
    elif len(words) == 7:
        name, arch, version = words[1:4]
    else:
        return None
    return _change("remove", name, arch, version if ":" in version else "0:" + version, "", "")


def _dnf_sources(changes):
    wanted = [_rpm_spec(entry) for entry in changes if entry["new"]]
    if not wanted:
        return
    query = "%{name}|%{epoch}|%{version}|%{release}|%{arch}|%{sourcerpm}\\n"
    # The error output is not mixed in, it would end up between the lines.
    known = {}
    for line in _lines(_DNF + ["--quiet", "repoquery", "--qf", query] + wanted):
        fields = line.split("|")
        if len(fields) == 6:
            known["%s-%s:%s-%s.%s" % tuple(fields[:5])] = fields[5]
    for entry in changes:
        if entry["new"]:
            entry["source"] = known.get(_rpm_spec(entry), "")


def _dnf_held():
    held = []
    for line in _lines(["dnf", "--quiet", "versionlock", "list"]):
        found = re.match(r"Package name: (\S+)$", line)  # dnf 5
        if found:
            held.append(found.group(1))
        elif re.match(r"\S+-\d+:[^-]+-\S+$", line):  # dnf 4
            held.append(line.rsplit("-", 2)[0])
    try:
        with open("/etc/dnf/dnf.conf") as file:
            for line in file:
                key, _, value = line.partition("=")
                if key.strip() in ("exclude", "excludepkgs"):
                    held += value.replace(",", " ").split()
    except OSError:
        pass
    return sorted(set(held))


def dnf(changes, output, exclude=()):
    code = _call(_DNF + ["--assumeyes"] + _dnf_command(changes, exclude), output)
    return _result(
        code, changes, lambda entry: _rpm_versions("%s.%s" % (entry["name"], entry["arch"]))
    )


def _result(code, changes, versions):
    """The exit code alone is not enough: dnf skips unknown versions and reports success."""
    missing = []
    for entry in changes:
        found = versions(entry)
        removed = entry["action"] == "remove"
        if (entry["old"] in found) if removed else (entry["new"] not in found):
            missing.append("%s.%s" % (entry["name"], entry["arch"]))
    if code != 0:
        return {"state": "failed", "exit_code": code, "reason": "", "missing": missing}
    if missing:
        return {
            "state": "failed",
            "exit_code": 0,
            "reason": "not as requested: %s" % ", ".join(missing[:20]),
            "missing": missing,
        }
    return {"state": "done", "exit_code": 0}


def _dpkg_version(name):
    lines = _lines(["dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}\\n", name])
    found = [line.split(" ", 1)[1] for line in lines if line.startswith("installed ")]
    return found[0] if found else ""


def _dpkg_arch(name):
    lines = _lines(["dpkg-query", "-W", "-f", "${Architecture}\\n", name])
    return lines[0] if lines else ""


def _rpm_versions(name):
    query = "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n"
    return [line for line in _lines(["rpm", "-q", "--qf", query, name]) if " " not in line]


def _call(command, output):
    output.write(("$ %s\n" % " ".join(command)).encode())
    return subprocess.run(
        command, env=ENVIRONMENT, stdin=subprocess.DEVNULL, stdout=output, stderr=output
    ).returncode


def _only_looks(command):
    """Whether a command is one of those known to install nothing.

    The package managers have options that sound harmless and are not:
    `apt-get --assume-no install a=1` installs without asking.
    """
    if command[0] == "apt-get":
        return command[1] == "--simulate" or command in (_APT_UPDATE, _APT_CHECK)
    if command[0] == "dnf":
        looks = [word for word in command[1:] if not word.startswith("-")]
        return looks[:1] in (["makecache"], ["check"]) or (
            command[: len(_DNF + _DNF_ONLY_LOOK)] == _DNF + _DNF_ONLY_LOOK
        )
    return command == ["dpkg", "--audit"]


def _output(command, seconds):
    """Exit code and everything printed, only for commands that install nothing."""
    if not _only_looks(command):
        raise Impossible("not a harmless command: %s" % " ".join(command[:4]))
    try:
        done = subprocess.run(
            command,
            env=ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Impossible(str(exc))
    return done.returncode, done.stdout.decode("utf-8", "replace")


def _lines(command):
    done = subprocess.run(
        command,
        env=ENVIRONMENT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return done.stdout.decode("utf-8", "replace").splitlines()


# --- kernel modules -----------------------------------------------------------


def _check_modules(request):
    modules = request.get("modules")
    if not isinstance(modules, list) or not modules:
        raise Refused("invalid", "no modules")
    for entry in modules:
        if not isinstance(entry.get("name"), str) or not _MODULE.match(entry["name"]):
            raise Refused("invalid", "invalid name of a module")
        cves = entry.get("cves")
        if not isinstance(cves, list) or not all(
            isinstance(cve, str) and _NAME.match(cve) for cve in cves
        ):
            raise Refused("invalid", "invalid vulnerability")


def block(job, output):
    """Prevent modules from being loaded, and unload them if nobody uses them.

    A module in use stays until the next restart. Until then the block has no effect.
    """
    for entry in job["modules"]:
        problem = _obstacle(_module(entry["name"]))
        if problem:
            return {"state": "outdated", "reason": "%s: %s" % (entry["name"], problem)}
    for entry in job["modules"]:
        name = entry["name"]
        text = (
            "# Written by Hlidskjalf because of %s.\n"
            "# Remove it with the app once the fixed kernel is running.\n"
            "install %s /bin/false\n"
        ) % (" ".join(entry["cves"]), name)
        os.makedirs(MODPROBE, 0o755, exist_ok=True)
        _write(MODPROBE, _block_file(name), text, 0o644)
        output.write(("%s\n%s" % (os.path.join(MODPROBE, _block_file(name)), text)).encode())
        if not _blocked(name):
            os.unlink(os.path.join(MODPROBE, _block_file(name)))
            return {"state": "failed", "reason": "%s: another file allows loading it" % name}
        if _module(name)["loaded"]:
            _call(["rmmod", name], output)
    return {"state": "done", "exit_code": 0}


def unblock(job, output):
    """Remove our own files only. A module is loaded again when somebody needs it."""
    for entry in job["modules"]:
        path = os.path.join(MODPROBE, _block_file(entry["name"]))
        if os.path.lexists(path):
            os.unlink(path)
            output.write(("removed %s\n" % path).encode())
    return {"state": "done", "exit_code": 0}


def undo_block(request):
    """The same right away, as the last step of an update. Can be asked repeatedly."""
    _check_modules(request)
    with Lock(), open(os.devnull, "wb") as nowhere:
        if any(_status(name, None)["state"] not in FINAL for name in _jobs()):
            raise Refused("busy", "another job is running")
        try:
            unblock(request, nowhere)
        except OSError as exc:
            raise Refused("denied", str(exc))
    return {"state": "unblocked"}


def _block_file(name):
    return "hlidskjalf-%s.conf" % name


def _obstacle(module):
    """Why blocking would do nothing, or more harm than good."""
    if module["container"]:
        return "the kernel belongs to the host of this container"
    if module["builtin"]:
        return "it is built into the kernel"
    if module["holders"]:
        return "other modules need it: %s" % ", ".join(module["holders"])
    if module["needed"]:
        return "the server needs it to run"
    return ""


def _module(name):
    folder = os.path.join(KERNELS, os.uname().release)
    loaded = _loaded()
    known = os.path.isdir(os.path.join(SYS, "module", name))
    builtin = name in _module_files(os.path.join(folder, "modules.builtin"))
    used, holders = loaded.get(name, (0, []))
    return {
        "builtin": builtin,
        "exists": builtin or known or name in _module_files(os.path.join(folder, "modules.dep")),
        "loaded": name in loaded,
        "used": used,
        "holders": holders,
        "needed": name in _needed(loaded),
        "blocked": _blocked(name),
        "own": os.path.isfile(os.path.join(MODPROBE, _block_file(name))),
        "container": _lines(["systemd-detect-virt", "--container"])[:1] not in ([], ["none"]),
    }


def _module_files(path):
    """Names from modules.builtin or modules.dep. The files of modules may contain a "-"."""
    try:
        with open(path) as file:
            files = [line.split(":")[0].strip() for line in file]
    except OSError:
        return set()
    return {os.path.basename(path).split(".ko")[0].replace("-", "_") for path in files}


def _loaded():
    """How often each loaded module is used, and by which other modules."""
    found = {}
    with open(LOADED) as file:
        for line in file:
            name, _, used, holders = line.split()[:4]
            names = [holder for holder in holders.split(",") if holder not in ("", "-")]
            # Not a module, but the mark of one that cannot be unloaded.
            names = [holder for holder in names if holder != "[permanent]"]
            found[name] = (int(used) if used.isdigit() else 0, names)
    return found


def _blocked(name):
    """Asked of modprobe itself, because several files can say something about a module."""
    commands = []
    for line in _lines(["modprobe", "--showconfig"]):
        words = line.split(None, 2)
        if len(words) == 3 and words[0] == "install" and words[1].replace("-", "_") == name:
            commands.append(words[2].strip())
    return bool(commands) and all(
        re.match(r"(/usr)?/bin/(false|true)\Z", command) for command in commands
    )


def _needed(loaded):
    """Modules without which disks, file systems or the network would be missing.

    A network driver counts as unused, so unloading it would work and cut us off.
    """
    found = set()
    devices = glob.glob(SYS + "/class/net/*/device") + glob.glob(SYS + "/block/*/device")
    for path in map(os.path.realpath, devices):
        while path.startswith(os.path.realpath(SYS) + "/devices/"):
            driver = os.path.join(path, "driver", "module")
            if os.path.exists(driver):
                found.add(os.path.basename(os.path.realpath(driver)))
            path = os.path.dirname(path)
    kinds = {"bond": "bonding", "vlan": "8021q"}
    for path in glob.glob(SYS + "/class/net/*/uevent"):
        with open(path) as file:
            for line in file:
                key, _, value = line.strip().partition("=")
                if key == "DEVTYPE":
                    found.add(kinds.get(value, value))
    for device, start in (("dm-", "dm_"), ("md", ("md_", "raid"))):
        if glob.glob("%s/block/%s*" % (SYS, device)):
            found.update(name for name in loaded if name.startswith(start))
    with open("/proc/mounts") as file:
        found.update(line.split()[2].replace("-", "_") for line in file)
    return found


ACTIONS = {"update": update, "block": block, "unblock": unblock}
MANAGERS = {"apt": (refresh_apt, preview_apt), "dnf": (refresh_dnf, preview_dnf)}


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"]:
        run(sys.argv[2])
    else:
        # REQUEST and SOURCE are put in front by jobs.py.
        REQUEST["source"] = SOURCE  # noqa: F821
        print(MARKER + json.dumps(answer(REQUEST)))  # noqa: F821
