# SPDX-License-Identifier: Apache-2.0
"""Runs the probe on servers through Ansible, which is only started as a program.

Every requested server gets a result. One that did not answer is reported with
a reason and never left out.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import zlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from hlidskjalf_core import ansible
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import CollectError
from hlidskjalf_core.workspace import Workspace

PARALLEL = 10
CONNECT_SECONDS = 15
PROBE_SECONDS = 120
# Above the probe's own limit, so that a slow server answers with what it has.
HOST_SECONDS = PROBE_SECONDS + 60
# Expensive, and not needed for the health overview every few minutes.
SKIP = ("logs", "world_writable")

_DOCUMENT = re.compile(r'\{\s*"schema_version"')
_INTERPRETERS = (
    "python3 /usr/bin/python3 /usr/libexec/platform-python "
    "python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6"
)


@dataclass(frozen=True)
class Result:
    host: str
    document: dict[str, Any]
    # The installed packages as sent by the probe, or None if they are missing.
    packages: dict[str, str] | None = None


def collect(
    workspace: Workspace,
    hosts: Iterable[str],
    on_result: Callable[[Result], None],
    *,
    credentials: Mapping[str, Credentials] | None = None,
    cancel: threading.Event | None = None,
    parallel: int = PARALLEL,
    skip: Iterable[str] = SKIP,
) -> None:
    """Ask all hosts and pass on each result as soon as it is there.

    After cancelling, servers without an answer get no result at all.
    """
    waiting = {hashlib.sha256(host.encode()).hexdigest(): host for host in hosts}
    if not waiting:
        return
    cancel = cancel or threading.Event()
    with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
        work = Path(folder)
        results = work / "results"
        results.mkdir()
        (work / "launcher.sh").write_text(launcher(), encoding="utf-8")
        (work / "limit").write_text("\n".join(waiting.values()) + "\n", encoding="utf-8")
        variables = {
            "hlid_launcher": str(work / "launcher.sh"),
            "hlid_results": str(results),
            "hlid_skip": ",".join(skip),
            "hlid_timeout": HOST_SECONDS,
        }
        (work / "variables.json").write_text(json.dumps(variables), encoding="utf-8")

        def pick_up() -> None:
            for path in results.glob("*.json"):
                if host := waiting.pop(path.stem, None):
                    on_result(_result(host, path.read_text(encoding="utf-8")))

        rounds = -(-len(waiting) // parallel)
        problem = _run(
            workspace,
            work,
            credentials or {},
            parallel=parallel,
            seconds=rounds * (HOST_SECONDS + CONNECT_SECONDS + 15) + 60,
            cancel=cancel,
            tick=pick_up,
        )
        pick_up()
    if cancel.is_set():
        return
    for host in waiting.values():
        on_result(unreachable(host, "not_run", problem or "Ansible did not report a result"))


def launcher() -> str:
    """A shell script that carries both probes and starts the one that works there."""
    here = resources.files(__package__)
    packed = base64.b64encode(zlib.compress(here.joinpath("probe.py").read_bytes(), 9)).decode()
    code = f'import base64,zlib;exec(zlib.decompress(base64.b64decode("{packed}")))'
    minimal = here.joinpath("probe_min.sh").read_text(encoding="utf-8")
    return (
        f"for c in {_INTERPRETERS}; do\n"
        'p=$(command -v "$c" 2>/dev/null) || continue\n'
        "\"$p\" -c 'import sys; sys.exit(sys.version_info[:2] < (3, 6))' "
        ">/dev/null 2>&1 || continue\n"
        f'exec "$p" -c \'{code}\' --deadline {PROBE_SECONDS} "$@"\n'
        "done\n"
    ) + minimal


def _run(
    workspace: Workspace,
    work: Path,
    credentials: Mapping[str, Credentials],
    *,
    parallel: int,
    seconds: float,
    cancel: threading.Event,
    tick: Callable[[], None],
) -> str:
    """Run the playbook to its end. Returns what Ansible complained about."""
    playbook = resources.files(__package__).joinpath("collect.yml")
    with resources.as_file(playbook) as path, _in_memory(_inventory(credentials)) as secrets:
        command = [
            ansible.find_program("ansible-playbook"),
            *("-i", str(workspace.inventory_dir)),
            *("-i", f"/proc/self/fd/{secrets.fileno()}"),
            *("--limit", f"@{work / 'limit'}"),
            *("--forks", str(parallel)),
            *("-e", f"@{work / 'variables.json'}"),
            str(path),
        ]
        errors = work / "stderr"
        with errors.open("wb") as stderr:
            try:
                process = subprocess.Popen(
                    command,
                    cwd=workspace.root,
                    env=_environment(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr,
                    pass_fds=[secrets.fileno()],
                    # Its own session: ssh cannot ask questions in a terminal, and
                    # everything it started can be stopped together.
                    start_new_session=True,
                )
            except OSError as exc:
                raise CollectError("Ansible cannot be started: {reason}", reason=exc) from exc
            timed_out = _wait(process, seconds, cancel, tick)
    if timed_out:
        return f"Ansible was stopped after {seconds:.0f} seconds"
    return ansible.reason(errors.read_text(encoding="utf-8", errors="replace"))


def _wait(
    process: subprocess.Popen, seconds: float, cancel: threading.Event, tick: Callable[[], None]
) -> bool:
    """Wait for the end, a cancellation or the time limit. True if the limit was reached."""
    remaining = seconds
    try:
        while process.poll() is None and not cancel.is_set() and remaining > 0:
            tick()
            cancel.wait(0.2)
            remaining -= 0.2
        return process.poll() is None and not cancel.is_set()
    finally:
        _stop(process)


def _stop(process: subprocess.Popen) -> None:
    for sign in (signal.SIGTERM, signal.SIGKILL):
        if process.poll() is not None:
            return
        os.killpg(process.pid, sign)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue


def _environment() -> dict[str, str]:
    return os.environ | {
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_TIMEOUT": str(CONNECT_SECONDS),
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "ANSIBLE_CALLBACKS_ENABLED": "ansible.builtin.default",
        "ANSIBLE_LOG_PATH": "/dev/null",  # the answers do not belong in a log file
        "ANSIBLE_NOCOLOR": "1",
        "PYTHONWARNINGS": "ignore",
        # No window asking for a key passphrase every few minutes. Ansible sets
        # this itself for servers with a stored password.
        "SSH_ASKPASS_REQUIRE": "never",
    }


def _inventory(credentials: Mapping[str, Credentials]) -> str:
    """A second inventory that adds the passwords to the servers."""
    hosts: dict[str, dict[str, Any]] = {}
    for host, known in credentials.items():
        variables = hosts[host] = {}
        if known.ssh is not None:
            variables["ansible_password"] = {"__ansible_unsafe": known.ssh}
        if known.sudo is not None:
            variables["hlid_sudo"] = True
            variables["ansible_become_password"] = {"__ansible_unsafe": known.sudo}
    return json.dumps({"all": {"hosts": hosts}})


def _in_memory(text: str):
    """A file that never exists on disk. Passwords must not show up in the process list either."""
    file = os.fdopen(os.memfd_create("hlidskjalf", os.MFD_CLOEXEC), "w+", encoding="utf-8")
    file.write(text)
    file.flush()
    file.seek(0)
    return file


# --- interpreting the answers -------------------------------------------------


def _result(host: str, text: str) -> Result:
    try:
        answer = json.loads(text)
    except ValueError as exc:
        return unreachable(host, "output_invalid", f"unreadable result: {exc}")
    message = str(answer.get("msg") or "")
    if answer.get("unreachable"):
        return unreachable(host, _kind(message), message)
    output = str(answer.get("stdout") or "")
    # Login scripts may print something first.
    start = _DOCUMENT.search(output)
    if not start:
        details = str(answer.get("stderr") or "").strip() or output.strip() or message
        kind = _kind(message)
        return unreachable(host, kind if kind != "unknown" else "probe_crash", details[-500:])
    try:
        document, _ = json.JSONDecoder().raw_decode(output, start.start())
    except ValueError as exc:
        return unreachable(host, "output_invalid", f"the answer is not valid JSON: {exc}")
    document["host"] = host
    packages = document.pop("package_list", None) or {}
    if "gzip" in packages:
        return Result(host, document, packages)
    document["packages_missing"] = str(packages.get("error") or "no package list was sent")
    return Result(host, document)


def package_text(packages: Mapping[str, str]) -> str:
    """The package list in the format named by `packages["format"]`."""
    return zlib.decompress(base64.b64decode(packages["gzip"]), wbits=31).decode("utf-8", "replace")


def unreachable(host: str, kind: str, reason: str) -> Result:
    return Result(
        host,
        {
            "schema_version": 1,
            "probe_mode": "unreachable",
            "host": host,
            "collected_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "error": {"kind": kind, "reason": " ".join(reason.split())[:500]},
            "probes": {},
        },
    )


_KINDS = (
    ("sudo", ("sudo password", "become password", "privilege escalation", "not in the sudoers")),
    ("ssh_host_key", ("host key", "remote host identification has changed")),
    ("ssh_auth", ("permission denied", "authentication fail", "too many authentication")),
    ("dns", ("could not resolve", "name or service not known")),
    ("ssh_timeout", ("timed out", "timeout")),
    ("ssh_refused", ("connection refused",)),
    ("no_route", ("no route to host", "network is unreachable")),
    ("probe_timeout", ("time frame",)),
)


def _kind(message: str) -> str:
    message = message.lower()
    return next((kind for kind, signs in _KINDS if any(s in message for s in signs)), "unknown")
