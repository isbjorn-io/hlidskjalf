#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fact probe: the whole read-only state of one Linux host as JSON.

It is handed to the host's Python as an argument and runs from memory, so not
even a temporary file is created there (see ``runner.py``). It must therefore
stay small: Linux limits one argument to 128 KiB.

Language floor is **Python 3.6, standard library only**. Stock RHEL 8 ships
3.6 and Ubuntu 20.04 ships 3.8, and both are in scope; ansible-core's own
modules would refuse those hosts, which is why nothing here is a module.
No dataclasses, no ``from __future__ import annotations``, no walrus, no
``subprocess.run(capture_output=...)``.

Rules this file lives by:

* **It changes nothing.** No writes, no package manager metadata refresh, no
  cache, no service interaction. Package managers run cache-only.
* **Every command runs with LC_ALL=C and stdin closed.** Without the first,
  ``df`` answers in the host's locale; without the second, ``dnf`` blocks on a
  GPG prompt until the deadline.
* **Nothing from the host is interpolated into a shell.** Every command is an
  argv list; there is no ``shell=True`` anywhere.
* **It bounds itself.** nice/ionice, a total deadline, a deadline per probe,
  and a narrow search space for the expensive ones.
* **Credentials never leave the host.** Log example lines are stripped of
  credential patterns here, not centrally. Container environments, commands and
  health check output are never requested, they often contain passwords.
"""

import argparse
import base64
import calendar
import errno
import glob
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

SCHEMA_VERSION = 1
PROBE_VERSION = "0.1.0"

# --- budget -----------------------------------------------------------------

DEFAULT_TOTAL_DEADLINE = 120.0
DEFAULT_PROBE_DEADLINE = 10.0
PROBE_DEADLINES = {
    "disk_health": 30.0,
    "logs": 45.0,
    "world_writable": 15.0,
    "containers": 30.0,
    "backup": 15.0,
}

# --- caps (docs/probe-contract.md §3) ---------------------------------------

CAP_LIST = 25
CAP_CONTAINERS = 200
CAP_IMAGES = 200
CAP_FILESYSTEMS = 40
CAP_SOCKETS = 60
CAP_SIGNATURES = 40
CAP_SECURITY_PACKAGES = 50
CAP_DEVICES = 24
CAP_TOP_PROCESSES = 5
CAP_EXAMPLE_CHARS = 300
CAP_REASON_CHARS = 200
MAX_DOC_BYTES = 262144
MAX_PACKAGE_LIST_BYTES = 16 * 1024 * 1024
MAX_BACKUP_FILES = 20000

# Blocks are dropped in this order when the assembled document is still too
# large. Cheapest information loss first.
DROP_ORDER = ["logs", "world_writable", "certs", "listening_sockets", "disk_health"]

MAX_LOG_LINES = 200000
MAX_FILE_BYTES = 1 << 20

EXCLUDED_FSTYPES = frozenset(
    [
        "tmpfs",
        "devtmpfs",
        "devpts",
        "sysfs",
        "proc",
        "cgroup",
        "cgroup2",
        "securityfs",
        "debugfs",
        "tracefs",
        "configfs",
        "pstore",
        "bpf",
        "mqueue",
        "hugetlbfs",
        "autofs",
        "binfmt_misc",
        "efivarfs",
        "squashfs",
        "overlay",
        "ramfs",
        "fusectl",
        "nsfs",
        "selinuxfs",
        "rpc_pipefs",
    ]
)
NETWORK_FSTYPES = frozenset(
    [
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "ceph",
        "glusterfs",
        "fuse.sshfs",
        "fuse.s3fs",
        "afs",
        "9p",
    ]
)

WORLD_WRITABLE_ROOTS = ["/etc", "/opt", "/srv", "/usr/local", "/home", "/tmp", "/var/tmp"]
WORLD_WRITABLE_DEPTH = 6
CERT_ROOTS = ["/etc/ssl", "/etc/pki", "/etc/letsencrypt"]
CERT_DEPTH = 4
# Certificate authorities and signing keys that ship with the system. They say nothing
# about this server, and expired ones among them are normal.
_CERT_IGNORED = re.compile(
    r"^/etc/(ssl/certs/ca-certificates\.crt$|ssl/certs/ca-bundle|ssl/ca-bundle"
    r"|pki/(ca-trust|fwupd|fwupd-metadata|rpm-gpg|product|product-default|entitlement|consumer)/"
    r"|pki/tls/certs/ca-bundle"
    # Every certificate Let's Encrypt ever issued. The current ones are in "live".
    r"|letsencrypt/archive/)"
)
CERT_CANDIDATE_CAP = 40

BLOCKS = [
    "identity",
    "reboot",
    "packages",
    "update_automation",
    "services",
    "filesystems",
    "memory",
    "load",
    "sshd",
    "sudo",
    "accounts",
    "listening_sockets",
    "firewall",
    "mac",
    "time_sync",
    "dns",
    "certs",
    "logs",
    "world_writable",
    "disk_health",
    "containers",
    "backup",
    "modules",
]


# ============================================================================
# plumbing
# ============================================================================


class Deadline(object):
    """Wall-clock budget for the whole run and for the probe currently active."""

    def __init__(self, total):
        self.started = time.monotonic()
        self.total = total
        self._probe_until = None

    def enter(self, seconds):
        self._probe_until = time.monotonic() + seconds

    def leave(self):
        self._probe_until = None

    def total_remaining(self):
        return self.total - (time.monotonic() - self.started)

    def remaining(self):
        left = self.total_remaining()
        if self._probe_until is not None:
            left = min(left, self._probe_until - time.monotonic())
        return left

    def expired(self):
        return self.remaining() <= 0.0

    def total_expired(self):
        return self.total_remaining() <= 0.0


class Result(object):
    """Outcome of one command: never raises, always answers."""

    def __init__(self, rc, out, err, timed_out=False, missing=False, denied=False):
        self.rc = rc
        self.out = out
        self.err = err
        self.timed_out = timed_out
        self.missing = missing
        self.denied = denied

    @property
    def ok(self):
        return self.rc == 0 and not (self.timed_out or self.missing or self.denied)

    def lines(self):
        return [ln for ln in self.out.splitlines() if ln.strip()]


# sudo -n prints one of these when no passwordless rule matches. Distinguishing
# "you may not" from "it broke" is what keeps a missing optional grant out of
# the score.
_SUDO_DENIED = re.compile(
    r"(a (terminal|password) is required|no tty present|not allowed to execute"
    r"|may not run|sudo: a password is required)",
    re.I,
)


class Runner(object):
    def __init__(self, deadline):
        self.deadline = deadline
        self.env = dict(os.environ)
        self.env["LC_ALL"] = "C"
        self.env["LANG"] = "C"
        self.env["LANGUAGE"] = "C"
        # Anything that would make a package manager chatty or interactive.
        self.env["DEBIAN_FRONTEND"] = "noninteractive"
        self.env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:" + self.env.get("PATH", "")
        self._which = {}

    def which(self, name):
        if name not in self._which:
            self._which[name] = shutil.which(name)
        return self._which[name]

    def run(self, argv, timeout=None):
        """Run argv. Never raises; a failure is a Result, not an exception."""
        budget = self.deadline.remaining()
        if timeout is None:
            timeout = budget
        timeout = min(timeout, budget)
        if timeout <= 0:
            return Result(-1, "", "deadline exceeded before start", timed_out=True)
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=self.env,
                close_fds=True,
            )
        except OSError as exc:
            missing = exc.errno in (errno.ENOENT, errno.EACCES)
            return Result(-1, "", str(exc), missing=missing)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(proc)
            return Result(-1, "", "timed out after %.0fs" % timeout, timed_out=True)
        return Result(proc.returncode, _text(out), _text(err))

    def sudo(self, argv, timeout=None):
        """Run one elevated command through the narrow allow-list.

        ``-n`` never prompts, so a host without the sudoers drop-in answers
        immediately instead of hanging until the deadline.
        """
        if os.geteuid() == 0:
            return self.run(argv, timeout=timeout)
        if not self.which("sudo"):
            return Result(-1, "", "sudo not installed", missing=True)
        res = self.run(["sudo", "-n"] + list(argv), timeout=timeout)
        if not res.ok and _SUDO_DENIED.search(res.err or ""):
            return Result(res.rc, res.out, res.err, denied=True)
        return res

    def stream(self, argv, handler, timeout=None, max_lines=None):
        """Feed stdout line by line to handler, without ever holding it all.

        The journal of a busy host is hundreds of megabytes; reading it into a
        string to slice it afterwards is the bug this method exists to avoid.
        """
        budget = self.deadline.remaining()
        timeout = budget if timeout is None else min(timeout, budget)
        if timeout <= 0:
            return Result(-1, "", "deadline exceeded before start", timed_out=True)
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=self.env,
                close_fds=True,
            )
        except OSError as exc:
            missing = exc.errno in (errno.ENOENT, errno.EACCES)
            return Result(-1, "", str(exc), missing=missing)

        # A watchdog, not an in-loop check. A command that runs long while
        # printing nothing — journalctl hunting for a cursor it will never find
        # — produces no loop iterations at all, so a check inside the loop
        # would never fire and the deadline would be silently unenforced.
        expired = []
        timer = threading.Timer(timeout, lambda: (expired.append(True), _kill(proc)))
        timer.daemon = True
        timer.start()

        count = 0
        truncated = False
        try:
            for raw in proc.stdout:
                handler(_text(raw).rstrip("\n"))
                count += 1
                if max_lines is not None and count >= max_lines:
                    truncated = True
                    break
        finally:
            timer.cancel()
            stderr = _read_available(proc.stderr)
            _kill(proc)
        res = Result(0 if count else proc.returncode or 0, "", stderr, timed_out=bool(expired))
        res.line_count = count
        res.truncated = truncated or bool(expired)
        return res


def _read_available(stream):
    """Whatever is already in the pipe, without ever waiting for more.

    A blocking read here would sit outside the deadline machinery and hang the
    probe past its own budget.
    """
    if stream is None:
        return ""
    try:
        os.set_blocking(stream.fileno(), False)
        return _text(stream.read(8192) or b"")
    except (OSError, ValueError):
        return ""


def _kill(proc):
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=5)
    except Exception:  # noqa: BLE001 - teardown must not mask the real result
        pass


def _text(blob):
    if isinstance(blob, bytes):
        return blob.decode("utf-8", "replace")
    return blob or ""


def read_file(path, limit=MAX_FILE_BYTES):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except (IOError, OSError):
        return None


def read_lines(path, limit=MAX_FILE_BYTES):
    blob = read_file(path, limit)
    return blob.splitlines() if blob else []


def hash16(value):
    if not value:
        return None
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
    return "sha256:" + digest[:16]


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def capped(items, cap, total=None):
    total = len(items) if total is None else total
    shown = list(items[:cap])
    return {"total": total, "truncated": len(shown) < total, "items": shown}


def to_int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def to_float(value, default=None):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def pct(used, total):
    if not total:
        return None
    return int(round(100.0 * used / total))


# --- result builders --------------------------------------------------------


def ok(data):
    return {"status": "ok", "data": data}


def degraded(reason, data=None, missing=None):
    out = {"status": "degraded", "reason": reason[:CAP_REASON_CHARS]}
    if missing:
        out["missing_privilege"] = missing
    out["data"] = data if data is not None else {}
    return out


def unsupported(reason, missing=None):
    out = {"status": "unsupported", "reason": reason[:CAP_REASON_CHARS]}
    if missing:
        out["missing_privilege"] = missing
    return out


def failed(reason):
    return {"status": "failed", "reason": reason[:CAP_REASON_CHARS]}


def skipped(reason):
    return {"status": "skipped", "reason": reason[:CAP_REASON_CHARS]}


def sudo_gap(res, command, partial=None):
    """Translate a refused sudo call into the right status.

    A missing optional grant is not a failure — day one is meant to work with
    no changes to the host — so it never zeroes a category score. What it does
    is name the exact grant, so the report can say what an upgrade unlocks.
    """
    grant = "sudo:" + command
    if partial is not None:
        return degraded("requires root", partial, missing=grant)
    return unsupported("requires root", missing=grant)


# ============================================================================
# platform
# ============================================================================


class Platform(object):
    def __init__(self, runner):
        self.runner = runner
        self.os_release = self._os_release()
        self.id = self.os_release.get("ID", "").strip().lower()
        self.id_like = self.os_release.get("ID_LIKE", "").lower().split()
        self.version_id = self.os_release.get("VERSION_ID", "")
        self.codename = self.os_release.get("VERSION_CODENAME", "")
        self.pretty = self.os_release.get("PRETTY_NAME", "")
        self.family = self._family()

    @staticmethod
    def _os_release():
        out = {}
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            for line in read_lines(path):
                if "=" not in line or line.startswith("#"):
                    continue
                key, _, value = line.partition("=")
                out.setdefault(key.strip(), value.strip().strip('"').strip("'"))
            if out:
                break
        return out

    def _family(self):
        tokens = set([self.id] + self.id_like)
        if tokens & {"debian", "ubuntu", "raspbian", "linuxmint"}:
            return "debian"
        if tokens & {"rhel", "fedora", "centos", "rocky", "almalinux", "ol"}:
            return "rhel"
        if tokens & {"suse", "sles", "opensuse", "opensuse-leap"}:
            return "suse"
        return "other"

    def has(self, name):
        return self.runner.which(name) is not None


# ============================================================================
# probes
# ============================================================================


def probe_identity(ctx):
    run, plat = ctx.runner, ctx.platform
    data = {}

    data["hostname"] = socket.gethostname()
    # A command instead of socket.getfqdn(), which can wait for DNS without limit.
    fqdn = run.run(["hostname", "-f"], timeout=2).out.strip()
    if fqdn and fqdn != data["hostname"]:
        data["fqdn"] = fqdn

    data["os"] = {
        "id": plat.id,
        "id_like": plat.id_like,
        "family": plat.family,
        "version_id": plat.version_id,
        "codename": plat.codename,
        "pretty_name": plat.pretty,
    }

    uname = os.uname()
    data["kernel"] = {"release": uname.release, "version": uname.version, "arch": uname.machine}

    machine_id = read_file("/etc/machine-id", 64)
    if machine_id:
        data["machine_id_hash"] = hash16(machine_id.strip())
    product_uuid = read_file("/sys/class/dmi/id/product_uuid", 128)
    if product_uuid:
        data["product_uuid_hash"] = hash16(product_uuid.strip())
    boot_id = read_file("/proc/sys/kernel/random/boot_id", 64)
    if boot_id:
        data["boot_id"] = boot_id.strip()

    uptime_raw = read_file("/proc/uptime", 128)
    if uptime_raw:
        seconds = to_float(uptime_raw.split()[0], 0.0)
        data["uptime_seconds"] = int(seconds)
        data["booted_at"] = iso(time.time() - seconds)

    # Exit 1 means "none", i.e. bare metal. Treating a non-zero return as an
    # error here would report every physical machine as degraded.
    virt = run.run(["systemd-detect-virt"], timeout=3)
    kind = (virt.out or "").strip() or "none"
    if virt.missing:
        kind = "unknown"
    data["virtualization"] = {
        "type": kind,
        "role": "none" if kind in ("none", "unknown") else "guest",
    }

    vendor = (read_file("/sys/class/dmi/id/sys_vendor", 128) or "").strip()
    product = (read_file("/sys/class/dmi/id/product_name", 128) or "").strip()
    if vendor or product:
        data["product"] = {"vendor": vendor, "name": product}
    data["cloud"] = {"provider": _cloud_provider(vendor, product)}

    data["lifecycle"] = _lifecycle(plat)
    return ok(data)


def _cloud_provider(vendor, product):
    """Derived from DMI only.

    Querying a cloud metadata endpoint would be an outbound call the customer
    never configured, so it is not an option regardless of how convenient the
    answer would be.
    """
    blob = ("%s %s" % (vendor, product)).lower()
    for needle, name in (
        ("amazon", "aws"),
        ("ec2", "aws"),
        ("microsoft corporation", "azure"),
        ("google", "gcp"),
        ("digitalocean", "digitalocean"),
        ("hetzner", "hetzner"),
        ("openstack", "openstack"),
        ("alibaba", "alibaba"),
        ("oracle", "oci"),
    ):
        if needle in blob:
            return name
    return "none"


def _lifecycle(plat):
    """Only what the host itself knows.

    The built-in EOL table is not part of this file, and the sh fallback could
    never carry one — so precedence, the stale state and the table live in
    collectors/lifecycle.py. Guessing here would be worse than saying nothing.
    """
    support_end = plat.os_release.get("SUPPORT_END", "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", support_end):
        return _lifecycle_from_date(support_end, "os-release")

    row = _distro_info_row(plat)
    if row:
        eol = row.get("eol-server") or row.get("eol")
        if eol:
            out = _lifecycle_from_date(eol, "distro-info")
            regular = row.get("eol")
            if regular and regular != eol and _days_until(regular) < 0:
                out["note"] = "regular support ended %s; covered by LTS until %s" % (regular, eol)
            return out

    return {"status": "unknown", "source": "none"}


def _lifecycle_from_date(date_str, source):
    days = _days_until(date_str)
    return {
        "status": "eol" if days < 0 else "supported",
        "eol_date": date_str,
        "days_to_eol": days,
        "source": source,
    }


def _days_until(date_str):
    try:
        stamp = calendar.timegm(time.strptime(date_str, "%Y-%m-%d"))
    except ValueError:
        return 0
    return int((stamp - time.time()) // 86400)


def _distro_info_row(plat):
    """Debian and Ubuntu ship authoritative EOL dates in distro-info-data.

    Columns: version,codename,series,created,release,eol[,eol-server][,eol-esm]
    """
    name = "ubuntu" if plat.id == "ubuntu" else "debian" if plat.id == "debian" else None
    if not name:
        return None
    lines = read_lines("/usr/share/distro-info/%s.csv" % name)
    if len(lines) < 2:
        return None
    header = [c.strip() for c in lines[0].split(",")]
    wanted = plat.version_id.strip()
    for line in lines[1:]:
        cells = [c.strip() for c in line.split(",")]
        if not cells:
            continue
        row = dict(zip(header, cells))
        version = row.get("version", "")
        if version == wanted or version.split()[0:1] == [wanted]:
            return row
        if plat.codename and row.get("series") == plat.codename:
            return row
    return None


def probe_reboot(ctx):
    run, plat = ctx.runner, ctx.platform
    running = os.uname().release
    data = {"required": None, "reason": None, "source": None, "running_kernel": running}
    pending = []

    if plat.family == "debian":
        for path in ("/var/run/reboot-required", "/run/reboot-required"):
            if os.path.exists(path):
                data["required"] = True
                data["reason"] = "packages flagged reboot-required"
                data["source"] = "reboot-required-file"
                break
        else:
            data["required"] = False
            data["source"] = "reboot-required-file"
        pending = [p.strip() for p in read_lines("/run/reboot-required.pkgs") if p.strip()]
        pending = pending or [
            p.strip() for p in read_lines("/var/run/reboot-required.pkgs") if p.strip()
        ]

    elif plat.family == "rhel" and plat.has("needs-restarting"):
        # Exit 0 = no reboot needed, 1 = reboot needed. Anything else is a real
        # failure and falls through to the kernel comparison.
        res = run.run(["needs-restarting", "-r"], timeout=8)
        if res.rc in (0, 1):
            data["required"] = res.rc == 1
            data["reason"] = "needs-restarting reports a required reboot" if res.rc else None
            data["source"] = "needs-restarting"

    newest = _newest_installed_kernel(ctx)
    if newest:
        data["newest_installed_kernel"] = newest
        if data["required"] is None:
            data["required"] = _kernel_base(newest) != _kernel_base(running)
            data["source"] = "kernel-comparison"
            if data["required"]:
                data["reason"] = "running kernel is older than newest installed kernel"

    if data["required"] is None:
        return degraded("no reboot indicator available on this system", data)

    data["pending_packages"] = capped(sorted(set(pending)), CAP_LIST)
    return ok(data)


def _kernel_base(value):
    return re.sub(r"\.(x86_64|aarch64|i686|amd64|arm64)$", "", (value or "").strip())


def _newest_installed_kernel(ctx):
    """Newest by install time, not lexically — 7.1.10 sorts below 7.1.7."""
    run, plat = ctx.runner, ctx.platform
    if plat.family == "rhel" and plat.has("rpm"):
        for package in ("kernel-core", "kernel"):
            res = run.run(
                ["rpm", "-q", package, "--qf", "%{INSTALLTIME} %{EVR}.%{ARCH}\\n"], timeout=8
            )
            if not res.ok:
                continue
            rows = []
            for line in res.lines():
                parts = line.split(None, 1)
                if len(parts) == 2 and to_int(parts[0]) is not None:
                    rows.append((to_int(parts[0]), parts[1]))
            if rows:
                return sorted(rows)[-1][1]
    if plat.family == "debian" and plat.has("dpkg-query"):
        res = run.run(
            ["dpkg-query", "-W", "-f", "${Status} ${Package}\\n", "linux-image-*"], timeout=8
        )
        if res.ok:
            versions = []
            for line in res.lines():
                if not line.startswith("install ok installed"):
                    continue
                name = line.rsplit(" ", 1)[-1]
                match = re.match(r"^linux-image-(\d.*)$", name)
                if match:
                    versions.append(match.group(1))
            if versions:
                return sorted(versions, key=_version_key)[-1]
    return None


def _version_key(value):
    return [to_int(part, 0) if part.isdigit() else part for part in re.split(r"(\d+)", value or "")]


def probe_packages(ctx):
    plat = ctx.platform
    if plat.family == "debian" and plat.has("apt-get"):
        return _packages_apt(ctx)
    if plat.family == "rhel" and (plat.has("dnf") or plat.has("yum")):
        return _packages_dnf(ctx)
    return unsupported("no supported package manager found")


_APT_INST = re.compile(r"^Inst\s+(\S+)\s+\[([^\]]*)\]\s+\((\S+)\s+(.*?)\s*\[")


# Even when simulating, apt run by root updates its cache and a log otherwise.
_APT_QUIET = [
    "-o",
    "Dir::Cache::pkgcache=",
    "-o",
    "Dir::Cache::srcpkgcache=",
    "-o",
    "Dir::Log::Planner=/dev/null",
    "-o",
    "Dir::Log::Solver=/dev/null",
]


def _packages_apt(ctx):
    run = ctx.runner
    # No `apt-get update`: that is a network fetch and a cache write, both
    # forbidden here. The cost is possibly stale numbers, and that cost is made
    # visible as metadata_age_hours rather than hidden.
    res = run.run(
        ["apt-get", "-s", "-o", "Debug::NoLocking=true"] + _APT_QUIET + ["upgrade"], timeout=25
    )
    if not res.ok and not res.out:
        return failed("apt-get -s upgrade failed: %s" % _first_line(res.err))

    security, regular = [], 0
    for line in res.out.splitlines():
        match = _APT_INST.match(line)
        if not match:
            continue
        name, current, new, origins = match.groups()
        if "-security" in origins or "Debian-Security" in origins:
            security.append(
                {
                    "name": name,
                    "current_version": current,
                    "new_version": new,
                    "origin": _apt_origin(origins),
                }
            )
        else:
            regular += 1

    data = {
        "manager": "apt",
        "cache_only": True,
        "metadata_age_hours": _newest_mtime_hours(["/var/lib/apt/lists"], ("Release", "InRelease")),
        "updates": {
            "security": len(security),
            "regular": regular,
            "total": len(security) + regular,
        },
        "security_packages": capped(security, CAP_SECURITY_PACKAGES),
        "held": capped(
            run.run(["apt-mark"] + _APT_QUIET + ["showhold"], timeout=8).lines(), CAP_LIST
        ),
        "last_update_at": _last_dpkg_action(),
        # apt-check exists only on Ubuntu, writes its answer to stderr and mixes
        # Python warnings in. The Inst-line origin is portable and precise.
        "apt": {"security_source": "inst-origin"},
    }
    return ok(data)


def _apt_origin(origins):
    for part in re.split(r"[,\s]+", origins):
        if "-security" in part:
            return part.split("/")[-1]
    return origins.split()[0] if origins.split() else ""


def _last_dpkg_action():
    """dpkg.log stamps local time without a zone; convert via the host's own."""
    for line in reversed(read_lines("/var/log/dpkg.log")[-4000:]):
        parts = line.split()
        if len(parts) < 4 or parts[2] not in ("upgrade", "install"):
            continue
        try:
            struct = time.strptime(parts[0] + " " + parts[1], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        return iso(time.mktime(struct))
    return None


class _Dnf(object):
    """Runs dnf so that nothing it writes stays behind.

    Even with -C it writes logs, and for ordinary users dnf 4 creates a folder
    in /var/tmp whose place cannot be changed.
    """

    def __init__(self, ctx, tool):
        self.ctx, self.tool = ctx, tool

    def __enter__(self):
        self.folder = tempfile.mkdtemp(prefix="hlid-")
        self.before = self._own_folders()
        return self

    def __exit__(self, *_):
        for path in [self.folder] + sorted(self._own_folders() - self.before):
            shutil.rmtree(path, ignore_errors=True)

    @staticmethod
    def _own_folders():
        return set(
            path
            for path in glob.glob("/var/tmp/dnf-*")
            if os.geteuid() != 0 and os.lstat(path).st_uid == os.geteuid()
        )

    def run(self, argv, timeout):
        # -C is cache-only: no metadata over the network, no cache write.
        env = ["XDG_CACHE_HOME=" + self.folder, "XDG_STATE_HOME=" + self.folder]
        options = ["-q", "-C", "--setopt=logdir=" + self.folder]
        return self.ctx.runner.run(["env"] + env + [self.tool] + options + argv, timeout=timeout)


def _packages_dnf(ctx):
    with _Dnf(ctx, "dnf" if ctx.platform.has("dnf") else "yum") as dnf:
        return _read_dnf(ctx, dnf)


# dnf 5: "ALSA-1 security Important name-1-2.x86_64 2026-01-01", dnf 4 has
# only "ALSA-1 Important/Sec. name-1-2.x86_64".
_ADVISORY = re.compile(r"^(\S+)\s+(?:security\s+(\S+)|(\S+)/Sec\.)\s+(\S+)", re.I)


def _read_dnf(ctx, dnf):
    tool = dnf.tool

    # Exit 100 means "updates available" and is success, not failure.
    check = dnf.run(["check-update"], 30)
    if check.rc not in (0, 100) and not check.out:
        return failed("%s check-update failed: %s" % (tool, _first_line(check.err)))

    pending = {}
    for line in check.out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and "." in parts[0] and not line.startswith(" "):
            if parts[0].lower() in ("obsoleting", "upgrades", "security:"):
                continue
            pending[parts[0].rsplit(".", 1)[0]] = parts[1]

    security, advisories = [], []
    sec = dnf.run(["updateinfo", "list", "--security"], 30)
    seen_advisories = {}
    for line in sec.out.splitlines():
        match = _ADVISORY.match(line)
        if not match:
            continue
        advisory, package = match.group(1), match.group(4)
        severity = match.group(2) or match.group(3)
        name = re.sub(r"-\d[^-]*-[^-]*\.[^.]+$", "", package)
        security.append(
            {
                "name": name,
                "current_version": None,
                "new_version": pending.get(name),
                "advisory": advisory,
                "severity": severity,
            }
        )
        seen_advisories.setdefault(advisory, {"id": advisory, "severity": severity, "packages": 0})
        seen_advisories[advisory]["packages"] += 1
    advisories = list(seen_advisories.values())

    security_names = {entry["name"] for entry in security}
    data = {
        "manager": "dnf" if tool == "dnf" else "yum",
        "cache_only": True,
        "metadata_age_hours": _newest_mtime_hours(
            ["/var/cache/libdnf5", "/var/cache/dnf", "/var/cache/yum"], ("repomd.xml",)
        ),
        "updates": {
            # Packages, not advisories: older advisories for one package add up.
            "security": len(security_names),
            "regular": len(set(pending) - security_names),
            "total": len(set(pending) | security_names),
        },
        "security_packages": capped(security, CAP_SECURITY_PACKAGES),
        "held": capped(_dnf_holds(dnf), CAP_LIST),
        "last_update_at": _last_rpm_action(ctx),
        "dnf": {"advisories": advisories[:CAP_LIST]},
    }
    return ok(data)


def _dnf_holds(dnf):
    res = dnf.run(["versionlock", "list"], 10)
    if res.ok:
        return [ln.strip() for ln in res.lines() if ln.strip() and not ln.startswith("#")]
    for line in read_lines("/etc/dnf/dnf.conf") + read_lines("/etc/yum.conf"):
        if line.strip().startswith("exclude"):
            return line.split("=", 1)[-1].split()
    return []


def _last_rpm_action(ctx):
    res = ctx.runner.run(["rpm", "-qa", "--qf", "%{INSTALLTIME}\\n"], timeout=15)
    stamps = [to_int(ln) for ln in res.lines()]
    stamps = [s for s in stamps if s]
    return iso(max(stamps)) if stamps else None


def _newest_mtime_hours(roots, names):
    """Age of the newest package metadata file, in hours.

    Turns "the cache-only answer may be stale" from a silent measurement error
    into a reportable fact.
    """
    newest = 0.0
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in filenames:
                if not filename.endswith(names):
                    continue
                try:
                    newest = max(newest, os.path.getmtime(os.path.join(dirpath, filename)))
                except OSError:
                    continue
    if not newest:
        return None
    return round(max(0.0, time.time() - newest) / 3600.0, 1)


def probe_update_automation(ctx):
    run, plat = ctx.runner, ctx.platform
    data = {
        "enabled": False,
        "mechanism": "none",
        "timer_state": None,
        "last_run_at": None,
        "config": {},
    }

    if plat.family == "debian":
        config = "\n".join(read_lines("/etc/apt/apt.conf.d/20auto-upgrades"))
        periodic = re.search(r'Unattended-Upgrade"?\s+"(\d+)"', config)
        if periodic and periodic.group(1) != "0":
            data.update({"enabled": True, "mechanism": "unattended-upgrades"})
            data["config"] = _unattended_config()
            state = run.run(["systemctl", "is-active", "apt-daily-upgrade.timer"], timeout=5)
            data["timer_state"] = (state.out or "").strip() or None
    elif plat.family == "rhel":
        for timer, mechanism in (
            ("dnf5-automatic.timer", "dnf5-automatic"),
            ("dnf-automatic-install.timer", "dnf-automatic"),
            ("dnf-automatic.timer", "dnf-automatic"),
            ("yum-cron", "yum-cron"),
        ):
            state = run.run(["systemctl", "is-enabled", timer], timeout=5)
            value = (state.out or "").strip()
            if value in ("enabled", "enabled-runtime"):
                data.update({"enabled": True, "mechanism": mechanism, "timer_state": value})
                data["config"] = _dnf_automatic_config()
                break
    return ok(data)


def _unattended_config():
    blob = "\n".join(read_lines("/etc/apt/apt.conf.d/50unattended-upgrades"))
    active = "\n".join(ln for ln in blob.splitlines() if not ln.strip().startswith("//"))
    return {
        "download_only": bool(re.search(r'Download-Only"?\s+"true"', active, re.I)),
        "security_only": "-updates" not in active,
        "auto_reboot": bool(re.search(r'Automatic-Reboot"?\s+"true"', active, re.I)),
    }


def _dnf_automatic_config():
    config = {}
    for line in read_lines("/etc/dnf/automatic.conf"):
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key == "upgrade_type":
            config["security_only"] = value == "security"
        elif key == "apply_updates":
            config["download_only"] = value.lower() in ("no", "false", "0")
        elif key == "reboot":
            config["auto_reboot"] = value not in ("never", "")
    return config


def probe_services(ctx):
    run = ctx.runner
    if not ctx.platform.has("systemctl"):
        return unsupported("systemd not present")

    state = run.run(["systemctl", "is-system-running"], timeout=6)
    system_state = (state.out or "").strip() or "unknown"

    # Plain text, not --output=json: json arrived in systemd 246 and RHEL 8
    # ships 239 — a host we must still be able to read.
    units = run.run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        timeout=15,
    )
    if not units.ok and not units.out:
        return failed("systemctl list-units failed: %s" % _first_line(units.err))

    loaded = {}
    for line in units.lines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        loaded[parts[0]] = {"name": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3]}

    enabled = set()
    files = run.run(
        [
            "systemctl",
            "list-unit-files",
            "--type=service",
            "--state=enabled",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        timeout=15,
    )
    for line in files.lines():
        parts = line.split()
        if parts:
            enabled.add(parts[0])

    restarts, restarts_available = _restart_counters(ctx)

    failed_units = []
    for unit in loaded.values():
        if unit["active"] == "failed" or unit["sub"] == "failed":
            entry = dict(unit)
            entry["n_restarts"] = restarts.get(unit["name"], 0)
            failed_units.append(entry)
    failed_units.sort(key=lambda u: (-u["n_restarts"], u["name"]))

    dead = sorted(
        name
        for name in enabled
        if loaded.get(name, {}).get("active") in ("inactive", "failed")
        and loaded.get(name, {}).get("sub") != "exited"
    )
    loops = sorted(
        ({"name": name, "n_restarts": count} for name, count in restarts.items() if count >= 3),
        key=lambda u: -u["n_restarts"],
    )

    data = {
        "system_state": system_state,
        "total_units": len(loaded),
        "failed_units": capped(failed_units, CAP_LIST),
        "enabled_but_dead": capped([{"name": n} for n in dead], CAP_LIST),
        "restart_loops": capped(loops, CAP_LIST),
    }
    if not restarts_available:
        return degraded("restart counters unavailable on this systemd version", data)
    return ok(data)


def _restart_counters(ctx):
    """One systemctl call for every service, rather than one per unit."""
    res = ctx.runner.run(
        ["systemctl", "show", "*.service", "--property=Id", "--property=NRestarts", "--no-pager"],
        timeout=15,
    )
    if not res.ok or "Id=" not in res.out:
        return {}, False
    counters, current = {}, {}
    for line in res.out.splitlines():
        if not line.strip():
            if current.get("Id"):
                counters[current["Id"]] = to_int(current.get("NRestarts"), 0) or 0
            current = {}
            continue
        key, _, value = line.partition("=")
        current[key] = value
    if current.get("Id"):
        counters[current["Id"]] = to_int(current.get("NRestarts"), 0) or 0
    return counters, True


def probe_filesystems(ctx):
    run = ctx.runner
    # -l keeps df away from network mounts: a hung NFS export blocks stat
    # indefinitely and would take the whole scan down with it.
    usage = run.run(["df", "-P", "-l", "-T"], timeout=10)
    if not usage.ok and not usage.out:
        return failed("df failed: %s" % _first_line(usage.err))
    inodes = run.run(["df", "-P", "-l", "-T", "-i"], timeout=10)

    readonly = _readonly_mounts()
    inode_rows = _df_rows(inodes.out)
    items = []
    for row in _df_rows(usage.out).values():
        if row["fstype"] in EXCLUDED_FSTYPES or row["fstype"].startswith("fuse."):
            continue
        inode_row = inode_rows.get(row["mount"])
        total_inodes = inode_row["total"] if inode_row else 0
        entry = {
            "mount": row["mount"],
            "source": row["source"],
            "fstype": row["fstype"],
            "size_kb": row["total"],
            "used_kb": row["used"],
            "use_percent": pct(row["used"], row["total"]),
            # btrfs and xfs without ftype report 0 inodes: not "none used",
            # but "this filesystem has no fixed inode table". null, never 0.
            "inodes_total": total_inodes or None,
            "inodes_used": inode_row["used"] if inode_row and total_inodes else None,
            "inodes_percent": pct(inode_row["used"], total_inodes)
            if inode_row and total_inodes
            else None,
            "readonly": row["mount"] in readonly,
            "flags": ["ro"] if row["mount"] in readonly else [],
        }
        items.append(entry)
    items.sort(key=lambda fs: -(fs["use_percent"] or 0))

    network = []
    if ctx.platform.has("findmnt"):
        res = run.run(
            ["findmnt", "-rn", "-t", ",".join(sorted(NETWORK_FSTYPES)), "-o", "TARGET,FSTYPE"],
            timeout=8,
        )
        for line in res.lines():
            parts = line.split()
            if len(parts) >= 2:
                network.append({"mount": parts[0], "fstype": parts[1]})

    return ok(
        {
            "items": capped(items, CAP_FILESYSTEMS),
            "network_mounts": capped(network, CAP_LIST),
            "excluded_fstypes": sorted(EXCLUDED_FSTYPES),
        }
    )


def _df_rows(blob):
    rows = {}
    for line in (blob or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        mount = " ".join(parts[6:])
        rows[mount] = {
            "source": parts[0],
            "fstype": parts[1],
            "total": to_int(parts[2], 0),
            "used": to_int(parts[3], 0),
            "mount": mount,
        }
    return rows


def _readonly_mounts():
    """A rw filesystem showing up as ro is usually the aftermath of I/O errors."""
    out = set()
    for line in read_lines("/proc/mounts"):
        parts = line.split()
        if len(parts) >= 4 and "ro" in parts[3].split(","):
            out.add(parts[1].replace("\\040", " "))
    return out


def probe_memory(ctx):
    info = {}
    for line in read_lines("/proc/meminfo"):
        key, _, value = line.partition(":")
        info[key.strip()] = to_int(value.split()[0] if value.split() else "", 0)
    if not info:
        return failed("/proc/meminfo unreadable")

    total = info.get("MemTotal", 0)
    # Against MemAvailable, not MemFree: otherwise every host with a warm page
    # cache reports 90% used and the finding is noise.
    available = info.get("MemAvailable", info.get("MemFree", 0))
    swap_total = info.get("SwapTotal", 0)
    swap_used = swap_total - info.get("SwapFree", 0)

    oom = 0
    for line in read_lines("/proc/vmstat"):
        if line.startswith("oom_kill "):
            oom = to_int(line.split()[1], 0)
    return ok(
        {
            "total_kb": total,
            "available_kb": available,
            "used_percent": pct(total - available, total),
            "swap_total_kb": swap_total,
            "swap_used_kb": swap_used,
            "swap_used_percent": pct(swap_used, swap_total) if swap_total else 0,
            # An exact counter from the kernel, independent of whether the logs
            # still reach back far enough to show the kills.
            "oom_kills_since_boot": oom,
        }
    )


def probe_load(ctx):
    raw = read_file("/proc/loadavg", 256)
    if not raw:
        return failed("/proc/loadavg unreadable")
    parts = raw.split()
    cpus = os.cpu_count() or 1
    data = {
        "load1": to_float(parts[0], 0.0),
        "load5": to_float(parts[1], 0.0),
        "load15": to_float(parts[2], 0.0),
        "cpu_count": cpus,
    }
    data["load15_per_cpu"] = round(data["load15"] / cpus, 2)

    pressure = {}
    for resource in ("cpu", "io", "memory"):
        for line in read_lines("/proc/pressure/%s" % resource):
            if line.startswith("some"):
                match = re.search(r"avg60=([\d.]+)", line)
                if match:
                    pressure["%s_avg60" % resource] = to_float(match.group(1))
    if pressure:
        data["pressure"] = pressure

    # comm, never cmdline: command lines routinely carry `--password=` and
    # `-p<secret>`, and this block travels straight into the report.
    res = ctx.runner.run(["ps", "-eo", "comm,pcpu,rss", "--sort=-pcpu", "--no-headers"], timeout=8)
    processes, total = [], 0
    for line in res.lines():
        parts = line.rsplit(None, 2)
        if len(parts) != 3:
            continue
        total += 1
        if len(processes) < CAP_TOP_PROCESSES:
            processes.append(
                {
                    "comm": parts[0].strip(),
                    "cpu_percent": to_float(parts[1], 0.0),
                    "rss_kb": to_int(parts[2], 0),
                }
            )
    data["top_processes"] = capped(processes, CAP_TOP_PROCESSES, total=total or len(processes))
    return ok(data)


def probe_disk_health(ctx):
    run, plat = ctx.runner, ctx.platform
    if not plat.has("smartctl"):
        return unsupported("smartctl not installed")
    if not plat.has("lsblk"):
        return unsupported("lsblk not installed")

    listing = run.run(["lsblk", "-dn", "-o", "NAME,TYPE"], timeout=8)
    names = [
        line.split()[0]
        for line in listing.lines()
        if len(line.split()) >= 2
        and line.split()[1] == "disk"
        and not line.split()[0].startswith(("zram", "loop", "ram"))
    ]
    if not names:
        return unsupported("no physical disks found")

    devices, denied = [], False
    for name in names[:CAP_DEVICES]:
        if ctx.deadline.remaining() < 3:
            break
        # -n standby leaves sleeping drives asleep. Waking an archive disk costs
        # 30 seconds and spin-up hours to learn that it is fine.
        res = run.sudo(["smartctl", "-n", "standby", "-H", "-A", "-j", "/dev/" + name], timeout=20)
        if res.denied:
            denied = True
            break
        devices.append(_smart_device(name, res))

    if denied:
        return sudo_gap(None, "/usr/sbin/smartctl")
    if not devices:
        return degraded(
            "no device could be read within the probe deadline",
            {"devices": capped([], CAP_DEVICES, total=len(names))},
        )
    return ok({"devices": capped(devices, CAP_DEVICES, total=len(names))})


def _smart_device(name, res):
    entry = {
        "name": name,
        "type": None,
        "smart_status": "unknown",
        "temperature_c": None,
        "power_on_hours": None,
    }
    try:
        doc = json.loads(res.out) if res.out.strip().startswith("{") else {}
    except ValueError:
        doc = {}
    if not doc:
        entry["note"] = "smartctl produced no parseable output"
        return entry

    entry["type"] = (doc.get("device") or {}).get("type")
    status = doc.get("smart_status")
    if isinstance(status, dict) and "passed" in status:
        entry["smart_status"] = "PASSED" if status["passed"] else "FAILED"
    entry["temperature_c"] = (doc.get("temperature") or {}).get("current")
    entry["power_on_hours"] = (doc.get("power_on_time") or {}).get("hours")

    nvme = doc.get("nvme_smart_health_information_log") or {}
    if nvme:
        entry["media_errors"] = nvme.get("media_errors")
        entry["wear_percent"] = nvme.get("percentage_used")
    else:
        for attr in (doc.get("ata_smart_attributes") or {}).get("table") or []:
            if attr.get("id") == 5:
                entry["reallocated_sectors"] = (attr.get("raw") or {}).get("value")
        entry.setdefault("reallocated_sectors", None)
        entry["wear_percent"] = None

    for message in (doc.get("smartctl") or {}).get("messages") or []:
        if "STANDBY" in (message.get("string") or "").upper():
            entry["note"] = "standby"
    return entry


def probe_sshd(ctx):
    run = ctx.runner
    binary = run.which("sshd") or "/usr/sbin/sshd"
    res = run.sudo([binary, "-T"], timeout=10)
    if res.denied:
        return sudo_gap(None, "/usr/sbin/sshd -T")
    if not res.ok:
        if res.missing:
            return unsupported("sshd not installed")
        if "Permission denied" in (res.err or ""):
            return sudo_gap(None, "/usr/sbin/sshd -T")
        return failed("sshd -T failed: %s" % _first_line(res.err))

    values = {}
    for line in res.lines():
        key, _, value = line.partition(" ")
        values.setdefault(key.lower(), []).append(value.strip())

    def first(key, default=None):
        return values.get(key, [default])[0]

    def flag(key):
        value = first(key)
        return None if value is None else value.lower() == "yes"

    config_text = "\n".join(read_lines("/etc/ssh/sshd_config"))
    data = {
        "permit_root_login": first("permitrootlogin"),
        "password_authentication": flag("passwordauthentication"),
        "pubkey_authentication": flag("pubkeyauthentication"),
        "permit_empty_passwords": flag("permitemptypasswords"),
        "kbd_interactive_authentication": flag("kbdinteractiveauthentication"),
        "x11_forwarding": flag("x11forwarding"),
        "allow_tcp_forwarding": first("allowtcpforwarding"),
        "max_auth_tries": to_int(first("maxauthtries")),
        "client_alive_interval": to_int(first("clientaliveinterval")),
        "use_dns": flag("usedns"),
        "ports": [to_int(p) for p in values.get("port", []) if to_int(p)],
        "listen_addresses": values.get("listenaddress", []),
        # sshd -T does not resolve Match blocks. Saying so lets the rule phrase
        # its finding carefully instead of issuing a possibly false all-clear.
        "has_match_blocks": bool(re.search(r"(?im)^\s*Match\s+\S", config_text)),
    }
    return ok(data)


def probe_sudo(ctx):
    run = ctx.runner
    self_res = run.run(["sudo", "-n", "-l"], timeout=8)
    privileges = []
    for line in self_res.lines():
        stripped = line.strip()
        if stripped.startswith("(") or stripped.startswith("NOPASSWD"):
            privileges.append(stripped[:200])
    data = {"self_privileges": capped(privileges, CAP_LIST)}

    rules = run.sudo(["grep", "-rhE", "^[^#]", "/etc/sudoers", "/etc/sudoers.d"], timeout=10)
    if rules.denied or not rules.ok:
        return degraded(
            "sudoers not readable",
            data,
            missing="sudo:/usr/bin/grep -rhE ^[^#] /etc/sudoers /etc/sudoers.d",
        )

    nopasswd_all, wildcard, groups_all = [], [], []
    for line in rules.lines():
        entry = line.strip()[:200]
        if not entry or entry.startswith("Defaults"):
            continue
        if "NOPASSWD" in entry and re.search(r"NOPASSWD:\s*ALL\s*$", entry):
            nopasswd_all.append(entry)
        if "*" in entry.split("=", 1)[-1]:
            wildcard.append(entry)
        if entry.startswith("%") and re.search(r"=\s*\(ALL(:ALL)?\)\s*ALL", entry):
            groups_all.append(entry.split()[0])
    data.update(
        {
            "nopasswd_all": capped(nopasswd_all, CAP_LIST),
            "wildcard_entries": capped(wildcard, CAP_LIST),
            "groups_with_all": capped(sorted(set(groups_all)), CAP_LIST),
        }
    )
    return ok(data)


def probe_accounts(ctx):
    # /etc/passwd is world readable, so uid 0, duplicate uids and system
    # accounts with a shell always work. /etc/shadow does not, which is the
    # only part that degrades.
    uid0, duplicates, with_shell = [], [], []
    by_uid = {}
    real_shells = re.compile(r"/(ba|z|k|c|tc|fi)?sh$|/bash$|/zsh$")
    for line in read_lines("/etc/passwd"):
        fields = line.split(":")
        if len(fields) < 7:
            continue
        name, uid, shell = fields[0], to_int(fields[2]), fields[6]
        if uid is None:
            continue
        by_uid.setdefault(uid, []).append(name)
        if uid == 0:
            uid0.append(name)
        if 0 < uid < 1000 and real_shells.search(shell):
            with_shell.append("%s:%s" % (name, shell))
    for uid, names in sorted(by_uid.items()):
        if len(names) > 1:
            duplicates.append("uid %d: %s" % (uid, ", ".join(sorted(names))))

    data = {
        "uid0_accounts": capped(sorted(uid0), CAP_LIST),
        "duplicate_uids": capped(duplicates, CAP_LIST),
        "system_accounts_with_shell": capped(sorted(with_shell), CAP_LIST),
        "shadow_readable": False,
    }

    shadow = ctx.runner.sudo(["getent", "shadow"], timeout=10)
    if shadow.denied or not shadow.ok:
        return degraded(
            "shadow not readable, password status unavailable",
            data,
            missing="sudo:/usr/bin/getent shadow",
        )

    empty, never_expires = [], []
    for line in shadow.lines():
        fields = line.split(":")
        if len(fields) < 5:
            continue
        name, secret, maxdays = fields[0], fields[1], fields[4]
        if secret == "":
            empty.append(name)
        if maxdays in ("", "99999") and secret not in ("!", "*", "!!", "!*"):
            never_expires.append(name)
    data["shadow_readable"] = True
    data["empty_password"] = capped(sorted(empty), CAP_LIST)
    data["password_never_expires"] = capped(sorted(never_expires), CAP_LIST)
    return ok(data)


_PRIVATE_NETS = (
    re.compile(r"^10\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^fe80:", re.I),
    re.compile(r"^f[cd][0-9a-f]{2}:", re.I),
)


def _socket_scope(address):
    """The distro- and tool-neutral statement, and the one carrying the finding."""
    address = (address or "").strip("[]").split("%")[0]
    if address.startswith("127.") or address in ("::1", "localhost"):
        return "loopback"
    if address in ("0.0.0.0", "::", "*"):
        return "public"
    for pattern in _PRIVATE_NETS:
        if pattern.match(address):
            return "private"
    if re.match(r"^[\d.]+$", address) or ":" in address:
        return "public"
    return "unknown"


_SS_PROCESS = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def probe_listening_sockets(ctx):
    run = ctx.runner
    if not ctx.platform.has("ss"):
        return unsupported("iproute2 (ss) not installed")

    elevated = run.sudo(["ss", "-tulpnH"], timeout=10)
    if elevated.ok:
        res, have_process = elevated, True
    else:
        res = run.run(["ss", "-tulpnH"], timeout=10)
        have_process = False
        if not res.ok and not res.out:
            return failed("ss failed: %s" % _first_line(res.err))

    items = []
    for line in res.lines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        address, _, port = local.rpartition(":")
        entry = {
            "proto": proto,
            "local_addr": address.strip("[]"),
            "port": to_int(port),
            "scope": _socket_scope(address),
            "process": None,
            "pid": None,
            "unit": None,
        }
        match = _SS_PROCESS.search(line)
        if match:
            entry["process"] = match.group(1)
            entry["pid"] = to_int(match.group(2))
        items.append(entry)

    order = {"public": 0, "unknown": 1, "private": 2, "loopback": 3}
    items.sort(key=lambda s: (order.get(s["scope"], 9), s["port"] or 0))
    data = {"items": capped(items, CAP_SOCKETS), "process_info_available": have_process}
    if not have_process:
        return degraded(
            "process information requires root", data, missing="sudo:/usr/sbin/ss -tulpnH"
        )
    return ok(data)


def probe_firewall(ctx):
    run, plat = ctx.runner, ctx.platform

    if plat.has("firewall-cmd"):
        state = run.run(["firewall-cmd", "--state"], timeout=8)
        active = (state.out or "").strip() == "running"
        data = {
            "backend": "firewalld",
            "active": active,
            "default_policy_input": "drop" if active else "accept",
            "rule_count": None,
        }
        listing = run.run(["firewall-cmd", "--list-all-zones"], timeout=12)
        if listing.ok:
            zones = _firewalld_zones(listing.out)
            default = run.run(["firewall-cmd", "--get-default-zone"], timeout=6)
            data["firewalld"] = {"default_zone": (default.out or "").strip(), "zones": zones}
            data["rule_count"] = sum(len(z["services"]) + len(z["ports"]) for z in zones)
            return ok(data)
        return degraded(
            "zone detail requires root", data, missing="sudo:/usr/bin/firewall-cmd --list-all-zones"
        )

    if plat.has("ufw"):
        res = run.sudo(["ufw", "status", "verbose"], timeout=10)
        if res.denied or not res.ok:
            return degraded(
                "rule set requires root",
                {
                    "backend": "ufw",
                    "active": None,
                    "default_policy_input": None,
                    "rule_count": None,
                },
                missing="sudo:/usr/sbin/ufw status verbose",
            )
        active = "Status: active" in res.out
        incoming = re.search(r"Default:\s+(\w+)\s+\(incoming\)", res.out)
        rules = [
            ln.strip() for ln in res.lines() if re.search(r"\b(ALLOW|DENY|REJECT|LIMIT)\b", ln)
        ]
        return ok(
            {
                "backend": "ufw",
                "active": active,
                "default_policy_input": incoming.group(1) if incoming else None,
                "rule_count": len(rules),
                "ufw": {"rules": rules[:CAP_LIST]},
            }
        )

    for backend, argv, grant in (
        ("nftables", ["nft", "list", "ruleset"], "sudo:/usr/sbin/nft list ruleset"),
        ("iptables", ["iptables", "-S"], "sudo:/usr/sbin/iptables -S"),
    ):
        if not plat.has(argv[0]):
            continue
        res = run.sudo(argv, timeout=12)
        if res.denied or not res.ok:
            return degraded(
                "rule set requires root",
                {
                    "backend": backend,
                    "active": None,
                    "default_policy_input": None,
                    "rule_count": None,
                },
                missing=grant,
            )
        lines = res.lines()
        if backend == "nftables":
            rules = [
                ln for ln in lines if ln.strip().startswith(("ip ", "tcp", "udp", "ct ", "meta"))
            ]
            policy = re.search(r"type filter hook input priority \S+;\s*policy (\w+)", res.out)
        else:
            rules = [ln for ln in lines if ln.startswith("-A")]
            policy = re.search(r"^-P INPUT (\w+)", res.out, re.M)
        return ok(
            {
                "backend": backend,
                "active": bool(rules),
                "default_policy_input": policy.group(1).lower() if policy else None,
                "rule_count": len(rules),
                backend: {"rule_count": len(rules)},
            }
        )

    return ok(
        {"backend": "none", "active": False, "default_policy_input": "accept", "rule_count": 0}
    )


def _firewalld_zones(blob):
    zones, current = [], None
    for line in (blob or "").splitlines():
        if line and not line.startswith(" ") and not line.startswith("\t"):
            current = {"name": line.split()[0], "interfaces": [], "services": [], "ports": []}
            zones.append(current)
        elif current is not None:
            stripped = line.strip()
            for key, field in (
                ("interfaces:", "interfaces"),
                ("services:", "services"),
                ("ports:", "ports"),
            ):
                if stripped.startswith(key):
                    current[field] = stripped[len(key) :].split()
    return zones[:CAP_LIST]


def probe_mac(ctx):
    run, plat = ctx.runner, ctx.platform

    if plat.has("getenforce"):
        mode = (run.run(["getenforce"], timeout=6).out or "").strip().lower()
        config_mode = None
        for line in read_lines("/etc/selinux/config"):
            if line.strip().startswith("SELINUX="):
                config_mode = line.split("=", 1)[1].strip().lower()
        selinux = {
            "mode": mode or "unknown",
            "config_mode": config_mode,
            "policy": None,
            "denials_24h": _selinux_denials(ctx),
        }
        status = run.run(["sestatus"], timeout=8)
        for line in status.lines():
            if line.lower().startswith("loaded policy name"):
                selinux["policy"] = line.split(":", 1)[1].strip()
        return ok({"backend": "selinux", "enforcing": mode == "enforcing", "selinux": selinux})

    enabled_flag = (read_file("/sys/module/apparmor/parameters/enabled", 8) or "").strip()
    if enabled_flag or plat.has("aa-status"):
        res = run.sudo(["aa-status", "--json"], timeout=10)
        if res.ok and res.out.strip().startswith("{"):
            try:
                doc = json.loads(res.out)
            except ValueError:
                doc = {}
            profiles = doc.get("profiles") or {}
            modes = {}
            for mode in profiles.values():
                modes[mode] = modes.get(mode, 0) + 1
            processes = doc.get("processes") or {}
            unconfined = sum(
                1
                for entries in processes.values()
                for entry in entries
                if entry.get("mode") == "unconfined"
            )
            return ok(
                {
                    "backend": "apparmor",
                    "enforcing": modes.get("enforce", 0) > 0,
                    "apparmor": {
                        "profiles_enforce": modes.get("enforce", 0),
                        "profiles_complain": modes.get("complain", 0),
                        "unconfined_procs": unconfined,
                    },
                }
            )
        # enforcing stays null rather than being inferred from the enabled flag:
        # "the module is loaded" is not "profiles are enforcing", and a rule
        # must be able to tell "unknown" from "no".
        return degraded(
            "profile counts require root",
            {
                "backend": "apparmor",
                "enforcing": None,
                "apparmor": {"enabled": enabled_flag == "Y"},
            },
            missing="sudo:/usr/sbin/aa-status --json",
        )

    return ok({"backend": "none", "enforcing": False})


def _selinux_denials(ctx):
    if not ctx.platform.has("journalctl"):
        return None
    res = ctx.runner.run(
        [
            "journalctl",
            "--since",
            "-24h",
            "--no-pager",
            "-o",
            "cat",
            "-n",
            "5000",
            "--grep",
            "avc: *denied",
        ],
        timeout=10,
    )
    if not res.ok:
        return None
    return len(res.lines())


def probe_time_sync(ctx):
    run, plat = ctx.runner, ctx.platform
    # timedatectl show, not --json: --json is far newer than the oldest
    # supported host, while the key=value form has always been there.
    res = run.run(["timedatectl", "show"], timeout=8)
    if not res.ok:
        return unsupported("timedatectl not available")
    values = {}
    for line in res.lines():
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()

    service = "none"
    if plat.has("chronyc") and run.run(["systemctl", "is-active", "chronyd"], timeout=5).ok:
        service = "chrony"
    elif run.run(["systemctl", "is-active", "chrony"], timeout=5).ok:
        service = "chrony"
    elif run.run(["systemctl", "is-active", "systemd-timesyncd"], timeout=5).ok:
        service = "systemd-timesyncd"
    elif run.run(["systemctl", "is-active", "ntpd"], timeout=5).ok:
        service = "ntpd"

    data = {
        "service": service,
        "ntp_enabled": values.get("NTP") == "yes",
        "synchronized": values.get("NTPSynchronized") == "yes",
        "timezone": values.get("Timezone"),
        # On a server this is a configuration finding: it produces clock jumps
        # at DST boundaries, which land in logs and in cursor windows.
        "rtc_in_local_tz": values.get("LocalRTC") == "yes",
        "offset_ms": None,
        "last_sync_at": None,
    }
    if service == "chrony" and plat.has("chronyc"):
        tracking = run.run(["chronyc", "-n", "tracking"], timeout=8)
        for line in tracking.lines():
            if line.startswith("System time"):
                offset = re.search(r"([\d.]+) seconds", line)
                if offset:
                    data["offset_ms"] = round(to_float(offset.group(1), 0.0) * 1000.0, 1)
            elif line.startswith("Stratum"):
                data["stratum"] = to_int(line.split(":", 1)[-1])
    return ok(data)


def probe_dns(ctx):
    lines = read_lines("/etc/resolv.conf")
    if not lines:
        return degraded("/etc/resolv.conf unreadable", {"resolver": "unknown", "nameservers": []})

    nameservers, search, options = [], [], []
    for line in lines:
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if parts[0] == "nameserver" and len(parts) > 1:
            nameservers.append(parts[1])
        elif parts[0] in ("search", "domain"):
            search.extend(parts[1:])
        elif parts[0] == "options":
            options.extend(parts[1:])

    blob = "\n".join(lines)
    resolver = "static"
    mode = None
    if "systemd-resolved" in blob or "127.0.0.53" in nameservers:
        resolver = "systemd-resolved"
        mode = "stub" if "127.0.0.53" in nameservers else "static"
    elif "resolvconf" in blob:
        resolver = "resolvconf"

    managed = "unknown"
    for needle, name in (
        ("NetworkManager", "NetworkManager"),
        ("systemd-resolved", "systemd-resolved"),
        ("resolvconf", "resolvconf"),
        ("cloud-init", "cloud-init"),
    ):
        if needle in blob:
            managed = name
            break

    # Configuration only. A test lookup would be an outbound call from the host
    # and, with DNS broken, would burn the probe deadline to say so.
    return ok(
        {
            "resolver": resolver,
            "nameservers": nameservers[:CAP_LIST],
            "search": search[:CAP_LIST],
            "options": options[:CAP_LIST],
            "resolv_conf_mode": mode,
            "managed_by": managed,
        }
    )


def probe_world_writable(ctx):
    run = ctx.runner
    roots = [root for root in WORLD_WRITABLE_ROOTS if os.path.isdir(root)]
    if not roots:
        return unsupported("none of the searched roots exist")

    # Never `find /`. The search space is narrow by construction, not by
    # timeout: on a file server a full walk saturates I/O for minutes.
    # Sticky-bit directories are excluded — 1777 on /tmp is correct.
    argv = (
        ["find"]
        + roots
        + [
            "-xdev",
            "-maxdepth",
            str(WORLD_WRITABLE_DEPTH),
            "(",
            "-type",
            "f",
            "-o",
            "-type",
            "d",
            ")",
            "-perm",
            "-0002",
            "!",
            "-perm",
            "-1000",
            "-printf",
            "%p\\t%m\\t%u\\t%y\\n",
        ]
    )
    res = run.run(argv, timeout=min(14.0, max(1.0, ctx.deadline.remaining())))

    paths = []
    for line in res.lines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        paths.append(
            {
                "path": parts[0],
                "mode": "0" + parts[1],
                "owner": parts[2],
                "type": "dir" if parts[3] == "d" else "file",
            }
        )
    data = {
        "paths": capped(paths, CAP_LIST),
        # In the document so the report can scope its claim honestly: "in these
        # roots, to depth 6" rather than "on this host".
        "searched_roots": roots,
        "method": "find -xdev -maxdepth %d" % WORLD_WRITABLE_DEPTH,
    }
    if res.timed_out:
        return degraded("deadline exceeded, partial result", data)
    return ok(data)


_CERT_SUBJECT = re.compile(r"(?:^|,|/)\s*CN\s*=\s*([^,/\n]+)")


def probe_certs(ctx):
    run, plat = ctx.runner, ctx.platform
    if not plat.has("openssl"):
        return unsupported("openssl not installed")
    roots = [root for root in CERT_ROOTS if os.path.isdir(root)]
    if not roots:
        return unsupported("none of the searched roots exist")

    argv = (
        ["find"]
        + roots
        + [
            "-maxdepth",
            str(CERT_DEPTH),
            "-type",
            "f",
            "(",
            "-name",
            "*.pem",
            "-o",
            "-name",
            "*.crt",
            "-o",
            "-name",
            "*.cer",
            ")",
        ]
    )
    listing = run.run(argv, timeout=8)
    candidates = [path for path in listing.lines() if not _CERT_IGNORED.match(path)]
    candidates = sorted(glob.glob("/etc/letsencrypt/live/*/cert.pem")) + candidates
    # Folders named "private" only hold keys and are closed on purpose.
    closed = [
        path
        for path in re.findall(r"^find: .(/.+?).: Permission denied$", listing.err or "", re.M)
        # The other one is closed and empty on every RHEL that nobody changed.
        if not path.endswith(("/private", "/etc/pki/rsyslog"))
        and not _CERT_IGNORED.match(path + "/")
    ]

    items, examined, skipped = [], 0, 0
    for path in candidates:
        if ctx.deadline.remaining() < 2 or examined >= CERT_CANDIDATE_CAP:
            skipped += 1
            continue
        blob = read_file(path, 64 * 1024)
        if blob is None:
            closed.append(path)
            continue
        # Private keys are never read, whatever the extension says.
        if "PRIVATE KEY-----" in blob:
            continue
        if "BEGIN CERTIFICATE" not in blob:
            continue
        examined += 1
        res = run.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate", "-in", path], timeout=5
        )
        if not res.ok:
            continue
        entry = _cert_entry(path, res.out)
        if entry:
            items.append(entry)

    items.sort(key=lambda c: c["days_remaining"] if c["days_remaining"] is not None else 99999)
    data = {
        "items": capped(items, CAP_LIST, total=max(len(items), examined)),
        "searched_roots": roots,
    }
    if closed:
        return degraded("not allowed to read %s" % ", ".join(closed), data, "read:" + closed[0])
    if skipped:
        return degraded("%d files were not examined" % skipped, data)
    return ok(data)


def _cert_entry(path, blob):
    subject = issuer = None
    not_after = None
    for line in blob.splitlines():
        if line.startswith("subject"):
            match = _CERT_SUBJECT.search(line)
            subject = match.group(1).strip() if match else None
        elif line.startswith("issuer"):
            match = _CERT_SUBJECT.search(line)
            issuer = match.group(1).strip() if match else None
        elif line.startswith("notAfter="):
            not_after = line.split("=", 1)[1].strip()
    if not not_after:
        return None
    try:
        stamp = calendar.timegm(time.strptime(not_after.replace(" GMT", ""), "%b %d %H:%M:%S %Y"))
    except ValueError:
        return None
    return {
        "path": path,
        "subject_cn": subject,
        "issuer_cn": issuer,
        "not_after": iso(stamp),
        "days_remaining": int((stamp - time.time()) // 86400),
        "self_signed": bool(subject and subject == issuer),
    }


# ============================================================================
# log digest
# ============================================================================

# Order matters: UUIDs before hex, addresses before numbers, paths before both.
_NORMALIZERS = [
    (
        re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
        "<UUID>",
    ),
    (re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I), "<MAC>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b", re.I), "<IP>"),
    (re.compile(r"\[\d+\]"), "[<N>]"),
    (re.compile(r"(?<![\w-])/[\w./+-]{2,}"), "<PATH>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<HEX>"),
    (re.compile(r"\b[0-9a-f]{8,}\b", re.I), "<HEX>"),
    (re.compile(r"\b\d+\b"), "<N>"),
]

_USER_PATTERNS = [
    (re.compile(r"(?i)\b(for|user|user=|invalid user)\s+(\S+)"), r"\1 <U>"),
]

# Removed on the host, not centrally: what must never leave, never leaves.
_CREDENTIALS = [
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|"
            r"auth[_-]?token|client[_-]?secret)\s*[=:]\s*\S+"
        ),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"(?i)\bauthorization\s*:\s*\S+(\s+\S+)?"), "Authorization: [REDACTED]"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://[REDACTED]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*"), "[REDACTED]"),
    (re.compile(r"(?i)\b([A-Za-z0-9_]*(?:secret|token|key))=[^\s,;]+"), r"\1=[REDACTED]"),
]

KNOWN_RULES = [
    (
        "oom_kill",
        re.compile(
            r"(?i)(out of memory: kill|oom-kill:|memory cgroup out of memory|"
            r"killed process \d+)"
        ),
    ),
    ("segfault", re.compile(r"(?i)(segfault at|general protection fault|traps: .* trap )")),
    (
        "io_error",
        re.compile(
            r"(?i)(blk_update_request: .*error|buffer i/o error|"
            r"i/o error, dev |critical (medium|target) error)"
        ),
    ),
    (
        "fs_error",
        re.compile(
            r"(?i)(ext4-fs error|xfs \(.*\): .*(corrupt|i/o error)|"
            r"btrfs .*(error|checksum)|remounting filesystem read-only)"
        ),
    ),
    (
        "mce",
        re.compile(
            r"(?i)(machine check events logged|\bmce: \[hardware error\]|"
            r"hardware error)"
        ),
    ),
    (
        "service_crash_loop",
        re.compile(
            r"(?i)(start request repeated too quickly|"
            r"scheduled restart job|failed with result)"
        ),
    ),
    (
        "auth_bruteforce",
        re.compile(
            r"(?i)(failed password for|authentication failure|"
            r"invalid user |failed publickey for|"
            r"maximum authentication attempts exceeded)"
        ),
    ),
    ("disk_full", re.compile(r"(?i)(no space left on device|disk quota exceeded)")),
    ("kernel_taint", re.compile(r"(?i)(kernel is tainted|taints kernel)")),
]

LOG_FILES = [
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/kern.log",
]


class Digest(object):
    """Signature counting, on the host. Raw lines never travel."""

    def __init__(self, redact_ips, redact_usernames):
        self.redact_ips = redact_ips
        self.redact_usernames = redact_usernames
        self.signatures = {}
        self.lines = 0

    def add(self, message, unit=None, identifier=None, priority=None, stamp=None):
        if not message:
            return
        self.lines += 1
        signature = self.normalize(message)
        key = (signature, unit or identifier or "")
        entry = self.signatures.get(key)
        if entry is None:
            entry = {
                "sig_hash": hash16(signature),
                "signature": signature[:CAP_EXAMPLE_CHARS],
                "example": self.sanitize(message)[:CAP_EXAMPLE_CHARS],
                "count": 0,
                "first_seen": stamp,
                "last_seen": stamp,
                "unit": unit,
                "identifier": identifier,
                "priority_min": priority,
                "priority_max": priority,
                "matched_rule": self.classify(message),
            }
            self.signatures[key] = entry
        entry["count"] += 1
        if stamp:
            entry["first_seen"] = entry["first_seen"] or stamp
            entry["last_seen"] = stamp
        if priority is not None:
            entry["priority_min"] = (
                min(entry["priority_min"], priority)
                if entry["priority_min"] is not None
                else priority
            )
            entry["priority_max"] = (
                max(entry["priority_max"], priority)
                if entry["priority_max"] is not None
                else priority
            )

    def normalize(self, message):
        text = message
        for pattern, replacement in _USER_PATTERNS:
            text = pattern.sub(replacement, text)
        for pattern, replacement in _NORMALIZERS:
            text = pattern.sub(replacement, text)
        return re.sub(r"\s+", " ", text).strip()

    def sanitize(self, message):
        """Weakly normalized: credentials out, everything operationally useful in.

        The attacking IP and the account being hammered are the point of the
        finding; stripping them would leave a line nobody can act on.
        """
        text = message
        for pattern, replacement in _CREDENTIALS:
            text = pattern.sub(replacement, text)
        if self.redact_ips:
            text = _NORMALIZERS[2][0].sub("<IP>", text)
            text = _NORMALIZERS[3][0].sub("<IP>", text)
        if self.redact_usernames:
            for pattern, replacement in _USER_PATTERNS:
                text = pattern.sub(replacement, text)
        return re.sub(r"\s+", " ", text).strip()

    @staticmethod
    def classify(message):
        for name, pattern in KNOWN_RULES:
            if pattern.search(message):
                return name
        return None

    def result(self):
        entries = sorted(
            self.signatures.values(), key=lambda e: (0 if e["matched_rule"] else 1, -e["count"])
        )
        known = {name: 0 for name, _ in KNOWN_RULES}
        for entry in self.signatures.values():
            if entry["matched_rule"]:
                known[entry["matched_rule"]] += entry["count"]
        return capped(entries, CAP_SIGNATURES), known


def probe_logs(ctx):
    plat = ctx.platform
    digest = Digest(ctx.args.redact_ips, ctx.args.redact_usernames)
    if plat.has("journalctl"):
        window = _digest_journal(ctx, digest)
        if window is None:
            return unsupported(
                "system journal not readable by the scan user", missing="group:systemd-journal"
            )
    else:
        window = _digest_files(ctx, digest)
        if window is None:
            return unsupported("no journald and no readable log files")

    signatures, known = digest.result()
    tainted = to_int((read_file("/proc/sys/kernel/tainted", 32) or "0").strip(), 0)
    return ok(
        {"window": window, "kernel_tainted": tainted, "signatures": signatures, "known": known}
    )


def _digest_journal(ctx, digest):
    # Cursor and timestamp are passed together, not as alternatives, and
    # journalctl applies both. The reason is a real failure mode: a cursor from
    # a different machine — a host reinstalled under the same inventory name —
    # is not rejected by journalctl. It is silently ignored, and the command
    # returns the *entire* journal, which would be counted as one 24-hour
    # window and would poison every trend derived from it. The timestamp is a
    # hard floor that a stale cursor cannot cross.
    argv = ["journalctl", "--no-pager", "-o", "json", "-p", "info"]
    mode = "window"
    if ctx.args.since_cursor:
        argv += ["--after-cursor", ctx.args.since_cursor]
        mode = "cursor"
    if ctx.args.since:
        argv += ["--since", _journal_time(ctx.args.since)]
        if mode != "cursor":
            mode = "since"
    elif not ctx.args.since_cursor:
        argv += ["--since", "-%dh" % ctx.args.window_hours]
    else:
        # A cursor with no floor from the caller still gets one.
        argv += ["--since", "-%dh" % ctx.args.window_hours]

    state = {"cursor": None, "first": None, "last": None, "readable": False}

    def handle(line):
        if not line.startswith("{"):
            return
        try:
            record = json.loads(line)
        except ValueError:
            return
        state["readable"] = True
        message = record.get("MESSAGE")
        # A binary journal entry arrives as a list of byte values, not a string.
        if isinstance(message, list):
            try:
                message = bytes(bytearray(message)).decode("utf-8", "replace")
            except (TypeError, ValueError):
                return
        if not isinstance(message, str):
            return
        stamp = to_int(record.get("__REALTIME_TIMESTAMP"))
        stamp_iso = iso(stamp / 1000000.0) if stamp else None
        state["cursor"] = record.get("__CURSOR") or state["cursor"]
        state["first"] = state["first"] or stamp_iso
        state["last"] = stamp_iso or state["last"]
        unit = record.get("_SYSTEMD_UNIT")
        digest.add(
            message,
            unit=unit,
            identifier=record.get("SYSLOG_IDENTIFIER"),
            priority=to_int(record.get("PRIORITY")),
            stamp=stamp_iso,
        )

    res = ctx.runner.stream(
        argv, handle, timeout=min(40.0, ctx.deadline.remaining()), max_lines=MAX_LOG_LINES
    )

    # A cursor from a different machine — a host reinstalled under the same
    # inventory name — makes journalctl refuse to seek and return nothing.
    # Reporting that as an empty digest would read as "quiet logs", which is
    # the most dangerous wrong answer this probe could give.
    # Either journalctl said so, or it burned the whole budget searching for a
    # cursor that is not in this machine's journal. Both mean the same thing.
    if mode == "cursor" and not state["readable"] and (_cursor_rejected(res.err) or res.timed_out):
        argv = [
            "journalctl",
            "--no-pager",
            "-o",
            "json",
            "-p",
            "info",
            "--since",
            "-%dh" % ctx.args.window_hours,
        ]
        res = ctx.runner.stream(
            argv, handle, timeout=min(30.0, ctx.deadline.remaining()), max_lines=MAX_LOG_LINES
        )
        mode = "cursor_lost"

    if not state["readable"] and not getattr(res, "line_count", 0):
        # An unreadable journal must not look like a quiet one. Returning an
        # empty digest here would render as "no problems found".
        probe = ctx.runner.run(["journalctl", "-n", "1", "--no-pager", "-o", "cat"], timeout=6)
        if not probe.ok:
            return None
    return {
        "mode": mode,
        "from": state["first"],
        "to": state["last"] or iso(time.time()),
        "cursor_end": state["cursor"],
        "lines_scanned": digest.lines,
        "truncated": bool(getattr(res, "truncated", False)),
        "sources": ["journald"],
    }


def _cursor_rejected(stderr):
    return bool(re.search(r"(?i)(failed to seek|invalid cursor|cursor.*not found)", stderr or ""))


def _journal_time(value):
    """journalctl reads bare timestamps as local time; be explicit instead."""
    return value.replace("T", " ").replace("Z", "") + " UTC"


_SYSLOG_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})")
_SYSLOG_BSD = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+(.*)$")


def _digest_files(ctx, digest):
    paths = [p for p in LOG_FILES + list(ctx.args.app_log_paths) if os.path.isfile(p)]
    paths = [p for p in paths if os.access(p, os.R_OK)]
    if not paths:
        return None
    used, first, last = [], None, None
    for path in paths:
        if ctx.deadline.remaining() < 3:
            break
        used.append(path)
        for line in _tail_lines(path, MAX_LOG_LINES // max(1, len(paths))):
            stamp, message = _parse_syslog(line)
            if message is None:
                continue
            first = first or stamp
            last = stamp or last
            digest.add(message, identifier=None, stamp=stamp)
    return {
        "mode": "file_tail",
        "from": first,
        "to": last or iso(time.time()),
        "cursor_end": None,
        "lines_scanned": digest.lines,
        "truncated": True,
        "sources": used,
    }


def _tail_lines(path, limit):
    try:
        size = os.path.getsize(path)
    except OSError:
        return []
    # Bounded read from the end: a rotated-but-huge syslog must not be pulled
    # into memory whole just to look at its tail.
    window = min(size, 8 * 1024 * 1024)
    try:
        with open(path, "rb") as handle:
            handle.seek(size - window)
            blob = handle.read(window).decode("utf-8", "replace")
    except (IOError, OSError):
        return []
    lines = blob.splitlines()
    if window < size and lines:
        lines = lines[1:]
    return lines[-limit:]


def _parse_syslog(line):
    match = _SYSLOG_ISO.match(line)
    if match:
        rest = line.split(None, 2)
        return "%sT%sZ" % (match.group(1), match.group(2)), (rest[2] if len(rest) > 2 else "")
    match = _SYSLOG_BSD.match(line)
    if match:
        # Traditional syslog omits the year; assume the current one.
        try:
            struct = time.strptime(
                "%s %s %s %s"
                % (match.group(1), match.group(2), time.strftime("%Y"), match.group(3)),
                "%b %d %Y %H:%M:%S",
            )
            stamp = iso(time.mktime(struct))
        except ValueError:
            stamp = None
        return stamp, match.group(4)
    return None, None


# --- containers -------------------------------------------------------------

# Only these fields are read. Go templates instead of the full JSON, because
# the full JSON contains the environment and with it passwords.
_CONTAINER = (
    '{"name":{{json .Name}},"image":{{json .Config.Image}},"image_id":{{json .Image}},'
    '"state":{{json .State.Status}},"exit_code":{{json .State.ExitCode}},'
    '"restarts":{{json .RestartCount}},"started_at":{{json .State.StartedAt}},'
    '"restart_policy":{{json .HostConfig.RestartPolicy.Name}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}'
)
_IMAGE = '{"id":{{json %s}},"tags":{{json .RepoTags}},"digests":{{json .RepoDigests}}}'


def probe_containers(ctx):
    engines, containers, images = [], [], []
    denied, problems = None, []
    if ctx.platform.has("docker") and not _docker_is_podman(ctx):
        engines.append("docker")
        call, denied, problem = _docker_access(ctx)
        if call:
            problems += _read_engine("docker", call, containers, images)
        elif problem:
            problems.append(problem)
    # Podman creates its storage directories on first use. Only ask where root
    # has used it before, and never as an ordinary user.
    if ctx.platform.has("podman") and _exists("/var/lib/containers/storage"):
        engines.append("podman")
        call = ctx.runner.sudo
        res = call(["podman", "ps", "-aq", "--no-trunc"], timeout=10)
        if res.denied or res.missing:
            denied = denied or "sudo:podman"
        elif not res.ok:
            problems.append("podman: " + _first_line(res.err))
        else:
            problems += _read_engine("podman", call, containers, images)
    if not engines:
        return unsupported("no container engine in use")

    containers.sort(key=lambda c: (c["state"] == "running", c["name"]))
    data = {
        "engines": engines,
        "containers": capped(containers, CAP_CONTAINERS),
        "images": capped(images, CAP_IMAGES),
    }
    if denied and not containers and not problems and len(engines) == 1:
        return unsupported("not allowed to talk to the container engine", missing=denied)
    if denied:
        return degraded("some containers are not visible without more rights", data, denied)
    if problems and not containers:
        return failed("; ".join(problems))
    if problems:
        return degraded("; ".join(problems), data)
    return ok(data)


def _exists(path):
    # Unlike os.path.exists, this is also true when a parent may not be entered.
    try:
        os.stat(path)
    except OSError as exc:
        return exc.errno == errno.EACCES
    return True


def _docker_is_podman(ctx):
    """The podman-docker package installs a docker command that calls podman."""
    with open(ctx.runner.which("docker"), "rb") as handle:
        return b"podman" in handle.read(400)


def _docker_access(ctx):
    """How to call docker: directly, through sudo, or not at all."""
    direct = ctx.runner.run(["docker", "ps", "-q"], timeout=10)
    if direct.ok:
        return ctx.runner.run, None, None
    if "permission denied" not in direct.err.lower():
        return None, None, "docker: " + _first_line(direct.err)
    elevated = ctx.runner.sudo(["docker", "ps", "-q"], timeout=10)
    if elevated.ok:
        return ctx.runner.sudo, None, None
    if elevated.denied or elevated.missing:
        return None, "group:docker", None
    return None, None, "docker: " + _first_line(elevated.err)


def _read_engine(engine, call, containers, images):
    """Append what one engine knows. Returns the problems met on the way."""
    listing = call([engine, "ps", "-aq", "--no-trunc"], timeout=10)
    if not listing.ok:
        return [engine + ": " + _first_line(listing.err)]
    rows, problems = _inspect(
        engine, call, ["inspect", "--type", "container"], _CONTAINER, listing.lines()
    )
    ids = set()
    for row in rows:
        row["engine"] = engine
        row["name"] = (row.get("name") or "").lstrip("/")
        row["health"] = row.get("health") or None
        row["project"] = row.get("project") or None
        row["image_id"] = _image_id(row.get("image_id"))
        ids.add(row["image_id"])
        containers.append(row)
    rows, more = _inspect(
        engine,
        call,
        ["image", "inspect"],
        _IMAGE % (".Id" if engine == "docker" else ".ID"),
        sorted(ids - {None}),
    )
    for row in rows:
        images.append(
            {
                "engine": engine,
                "id": _image_id(row.get("id")),
                "tags": row.get("tags") or [],
                "digests": row.get("digests") or [],
            }
        )
    return problems + more


def _image_id(value):
    if not value:
        return None
    return value if ":" in value else "sha256:" + value


def _inspect(engine, call, command, template, ids):
    rows, problems = [], []
    for start in range(0, len(ids), 50):
        # Containers may vanish between listing and inspecting. The command then
        # fails, but still prints the others.
        res = call(
            [engine] + command + ["--format", template] + ids[start : start + 50], timeout=15
        )
        for line in res.lines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                problems.append("%s: unexpected answer" % engine)
        if not res.ok and "no such" not in res.err.lower():
            problems.append(engine + ": " + _first_line(res.err))
    return rows, sorted(set(problems))


# --- backup -----------------------------------------------------------------

# dpkg-db-backup only copies the package database, which says nothing about backups.
_BACKUP_TIMER = re.compile(
    r"(?<!dpkg-db-)backup|restic|borg|rsnapshot|duplicity|duply|kopia|bareos", re.I
)


def probe_backup(ctx):
    paths = [_backup_path(ctx, path) for path in ctx.args.backup_paths[:CAP_LIST]]
    timers = _backup_timers(ctx)
    if not paths and not timers:
        return unsupported("no backup location configured and no known backup timer found")
    data = {"paths": paths, "timers": timers}
    unreadable = [entry["path"] for entry in paths if entry["exists"] and not entry["readable"]]
    if unreadable:
        return degraded(
            "not allowed to read %s" % ", ".join(unreadable), data, "read:" + unreadable[0]
        )
    return ok(data)


def _backup_path(ctx, path):
    """Age of the newest file at or below a path. Looks at names and dates only."""
    entry = {
        "path": path,
        "exists": _exists(path),
        "readable": True,
        "newest_at": None,
        "newest_bytes": None,
        "files": 0,
        "truncated": False,
    }
    if not entry["exists"]:
        return entry
    newest = None

    def look(name):
        info = os.lstat(name)
        entry["files"] += 1
        return (info.st_mtime, info.st_size)

    def denied(_error):
        entry["readable"] = False

    try:
        if not os.path.isdir(path):
            newest = look(path)
        else:
            for folder, _folders, names in os.walk(path, onerror=denied):
                for name in names:
                    if entry["files"] >= MAX_BACKUP_FILES or ctx.deadline.remaining() < 1:
                        entry["truncated"] = True
                        break
                    try:
                        found = look(os.path.join(folder, name))
                    except OSError:
                        continue
                    newest = max(newest, found) if newest else found
                if entry["truncated"]:
                    break
    except OSError:
        entry["readable"] = False
    if newest:
        entry["newest_at"], entry["newest_bytes"] = iso(newest[0]), newest[1]
    return entry


def _backup_timers(ctx):
    if not ctx.platform.has("systemctl"):
        return []
    listing = ctx.runner.run(
        ["systemctl", "list-unit-files", "--type=timer", "--plain", "--no-legend", "--no-pager"],
        timeout=10,
    )
    names = [line.split()[0] for line in listing.lines()]
    timers = []
    for name in [n for n in names if _BACKUP_TIMER.search(n) and "@." not in n][:CAP_LIST]:
        timer = _unit(ctx, name, "ActiveState", "Unit", "LastTriggerUSec")
        service = _unit(
            ctx, timer.get("Unit") or name[:-6] + ".service", "Result", "ExecMainExitTimestamp"
        )
        timers.append(
            {
                "name": name,
                "active": timer.get("ActiveState") == "active",
                "last_run_at": max(
                    _systemd_time(timer.get("LastTriggerUSec")) or "",
                    _systemd_time(service.get("ExecMainExitTimestamp")) or "",
                )
                or None,
                "last_result": service.get("Result") or None,
            }
        )
    return timers


def _unit(ctx, name, *properties):
    argv = ["env", "TZ=UTC", "systemctl", "show", name, "--no-pager"]
    res = ctx.runner.run(argv + ["--property=" + p for p in properties], timeout=5)
    return dict(line.split("=", 1) for line in res.lines() if "=" in line)


def _systemd_time(value):
    match = re.match(r"^\w{3} (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC$", value or "")
    return "%sT%sZ" % match.groups() if match else None


# --- package list -----------------------------------------------------------

# One line per package. Keep in step with probe_min.sh and the parser.
RPM_FORMAT = (
    "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}|%{MODULARITYLABEL}|%{VENDOR}\n"
)


def package_list(ctx):
    """The complete list of installed packages, compressed."""
    # Either tool can be installed on the other family, so the family decides.
    if ctx.platform.family == "debian" or not ctx.platform.has("rpm"):
        kind = "dpkg-status"
        try:
            with open("/var/lib/dpkg/status", "rb") as handle:
                raw = handle.read(MAX_PACKAGE_LIST_BYTES + 1)
        except (IOError, OSError) as exc:
            return {"error": str(exc)[:CAP_REASON_CHARS]}
    else:
        kind = "rpm-list"
        tags = ctx.runner.run(["rpm", "--querytags"], timeout=10).out.split()
        layout = RPM_FORMAT
        if "MODULARITYLABEL" not in tags:
            layout = layout.replace("%{MODULARITYLABEL}", "(none)")
        res = ctx.runner.run(["rpm", "-qa", "--qf", layout], timeout=60)
        if not res.ok:
            return {"error": "rpm: " + _first_line(res.err)}
        raw = res.out.encode("utf-8")
    if not raw.strip():
        return {"error": "the package list is empty"}
    if len(raw) > MAX_PACKAGE_LIST_BYTES:
        return {"error": "the package list is too large"}
    # mtime=0: the same packages must give the same text every time.
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0) as handle:
        handle.write(raw)
    out = {"format": kind, "gzip": base64.b64encode(packed.getvalue()).decode("ascii")}
    if ctx.platform.id == "fedora":
        out["advisories"] = _fedora_advisories(ctx)
    return out


def _fedora_advisories(ctx):
    """Security updates that are waiting, with their CVEs. None if dnf cannot tell.

    There is no public list of all vulnerabilities in Fedora packages, so this
    is the only source, and it only knows those that are fixed already.
    """
    with _Dnf(ctx, "dnf") as dnf:
        listing = dnf.run(["updateinfo", "list", "--security"], 30)
        details = dnf.run(["advisory", "info", "--security", "--json"], 30)
    try:
        known = json.loads(details.out or "null")
    except ValueError:
        known = None
    if not listing.ok or not details.ok or not isinstance(known, list):
        return None
    packages = {}
    for line in listing.lines():
        match = _ADVISORY.match(line)
        if match:
            packages.setdefault(match.group(1), []).append(match.group(4))
    found = []
    for entry in known:
        text = json.dumps([entry.get(key) for key in ("Title", "Description", "references")])
        found.append({
            "id": entry.get("Name"),
            "title": (entry.get("Title") or "")[:200],
            "severity": entry.get("Severity"),
            "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text))),
            "packages": sorted(packages.get(entry.get("Name"), [])),
        })
    return sorted(found, key=lambda item: item["id"] or "")


# ============================================================================
# kernel modules
# ============================================================================

# A file in an earlier folder replaces one of the same name in a later one.
MODPROBE_FOLDERS = (
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/usr/lib/modprobe.d",
    "/lib/modprobe.d",
)
LOADED_MODULES = "/proc/modules"
_NOTHING = re.compile(r"(/usr)?/bin/(false|true)\Z")


def probe_modules(ctx):
    """Kernel modules that cannot be loaded, whoever decided that, and whether they still are."""
    res = ctx.runner.run(["systemd-detect-virt", "--container"], timeout=3)
    if res.out.strip() not in ("", "none"):
        return unsupported("the kernel belongs to the host of this container")
    try:
        with io.open(LOADED_MODULES, encoding="utf-8", errors="replace") as handle:
            loaded = set(line.split()[0] for line in handle if line.strip())
    except (IOError, OSError) as exc:
        return failed("the loaded modules are unknown: %s" % exc)
    files, unreadable, commands = {}, [], {}
    for folder in MODPROBE_FOLDERS:
        try:
            names = os.listdir(folder)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable.append(folder)
            continue
        for name in names:
            if name.endswith(".conf"):
                files.setdefault(name, os.path.join(folder, name))
    for path in sorted(files.values()):
        try:
            with io.open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read(MAX_FILE_BYTES).replace("\\\n", " ")
        except (IOError, OSError):
            unreadable.append(path)
            continue
        for line in text.splitlines():
            words = line.split(None, 2)
            if len(words) == 3 and words[0] == "install":
                entry = (path, words[2].strip(), text)
                commands.setdefault(words[1].replace("-", "_"), []).append(entry)
    blocked = []
    for name, entries in sorted(commands.items()):
        if not all(_NOTHING.match(command) for _, command, _ in entries):
            continue
        own = [entry for entry in entries if _own_block(entry[0], name)]
        path, _, text = (own or entries)[0]
        blocked.append(
            {
                "name": name,
                "file": path,
                "own": bool(own),
                "loaded": name in loaded,
                "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text)))[:CAP_LIST],
            }
        )
    blocked.sort(key=lambda entry: (not entry["own"], not entry["cves"], entry["name"]))
    data = {"blocked": capped(blocked, CAP_CONTAINERS)}
    if unreadable:
        return degraded("not allowed to read %s" % ", ".join(unreadable[:3]), data)
    return ok(data)


def _own_block(path, name):
    return path == os.path.join(MODPROBE_FOLDERS[0], "hlidskjalf-%s.conf" % name)


# ============================================================================
# assembly
# ============================================================================

PROBES = [
    ("identity", probe_identity),
    ("reboot", probe_reboot),
    ("packages", probe_packages),
    ("update_automation", probe_update_automation),
    ("services", probe_services),
    ("filesystems", probe_filesystems),
    ("memory", probe_memory),
    ("load", probe_load),
    ("sshd", probe_sshd),
    ("sudo", probe_sudo),
    ("accounts", probe_accounts),
    ("listening_sockets", probe_listening_sockets),
    ("firewall", probe_firewall),
    ("mac", probe_mac),
    ("time_sync", probe_time_sync),
    ("dns", probe_dns),
    ("certs", probe_certs),
    ("containers", probe_containers),
    ("backup", probe_backup),
    ("modules", probe_modules),
    ("logs", probe_logs),
    # Last on purpose: the two most likely to spend their whole budget.
    ("world_writable", probe_world_writable),
    ("disk_health", probe_disk_health),
]


class Context(object):
    def __init__(self, args):
        self.args = args
        self.deadline = Deadline(args.deadline)
        self.runner = Runner(self.deadline)
        self.platform = Platform(self.runner)


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:120]
    return "no output"


def _be_nice():
    """A look at the server must not be the reason latency went up."""
    try:
        os.nice(10)
    except OSError:
        pass
    ionice = shutil.which("ionice")
    if ionice:
        try:
            subprocess.call(
                [ionice, "-c2", "-n7", "-p", str(os.getpid())],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
        except OSError:
            pass


def _enforce_size(document):
    """Drop blocks rather than emit a document that is cut mid-JSON."""
    encoded = json.dumps(document, separators=(",", ":"))
    if len(encoded.encode("utf-8")) <= MAX_DOC_BYTES:
        return document
    for name in DROP_ORDER:
        block = document["probes"].get(name)
        if not block or "data" not in block:
            continue
        duration = block.get("duration_ms")
        document["probes"][name] = degraded("dropped to meet document size limit")
        if duration is not None:
            document["probes"][name]["duration_ms"] = duration
        encoded = json.dumps(document, separators=(",", ":"))
        if len(encoded.encode("utf-8")) <= MAX_DOC_BYTES:
            break
    return document


def _string_list(text):
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return []
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def build_parser():
    parser = argparse.ArgumentParser(description="read-only fact probe")
    parser.add_argument(
        "--host", default=None, help="name the caller files this host under (inventory_hostname)"
    )
    parser.add_argument("--since-cursor", default="", help="journald cursor from the previous scan")
    parser.add_argument(
        "--since", default="", help="ISO-8601 UTC window start, used when no cursor exists"
    )
    parser.add_argument("--window-hours", type=int, default=24)
    parser.add_argument(
        "--app-log-paths", default="[]", help="JSON list of additional log files to digest"
    )
    parser.add_argument("--deadline", type=float, default=DEFAULT_TOTAL_DEADLINE)
    parser.add_argument("--skip", default="", help="comma-separated blocks to leave out")
    parser.add_argument(
        "--backup-paths", default="[]", help="JSON list of files or directories whose age matters"
    )
    parser.add_argument("--redact-ips", action="store_true")
    parser.add_argument("--redact-usernames", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.app_log_paths = _string_list(args.app_log_paths)
    args.backup_paths = _string_list(args.backup_paths)
    skip = set(args.skip.split(","))

    _be_nice()
    started = time.time()
    ctx = Context(args)

    probes = {}
    for name, function in PROBES:
        if name in skip:
            probes[name] = skipped("not requested")
            continue
        if ctx.deadline.total_expired():
            probes[name] = skipped("total deadline exceeded before this probe ran")
            continue
        budget = PROBE_DEADLINES.get(name, DEFAULT_PROBE_DEADLINE)
        ctx.deadline.enter(min(budget, max(0.0, ctx.deadline.total_remaining())))
        began = time.monotonic()
        try:
            result = function(ctx)
        except Exception as exc:  # noqa: BLE001 - one broken probe, not one broken scan
            result = failed("%s: %s" % (exc.__class__.__name__, exc))
        finally:
            ctx.deadline.leave()
        result["duration_ms"] = int((time.monotonic() - began) * 1000)
        probes[name] = result

    document = {
        "schema_version": SCHEMA_VERSION,
        "probe_version": PROBE_VERSION,
        "probe_mode": "full",
        "host": args.host or socket.gethostname(),
        "collected_at": iso(started),
        "duration_ms": int((time.time() - started) * 1000),
        "budget": {"total_deadline_s": args.deadline, "exceeded": ctx.deadline.total_expired()},
        "probes": {name: probes[name] for name in BLOCKS if name in probes},
    }
    document = _enforce_size(document)
    # Outside the blocks and their size limit: this is raw material for the CVE
    # matching and must never be shortened.
    ctx.deadline.enter(max(20.0, ctx.deadline.total_remaining()))
    document["package_list"] = package_list(ctx)
    json.dump(document, sys.stdout, sort_keys=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
