# SPDX-License-Identifier: Apache-2.0
"""Runs the playbooks of this package. Ansible is only started as a program.

Passwords are handed over in memory. They never appear in a file, in the
environment or in the process list.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
from collections.abc import Callable, Mapping
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from hlidskjalf_core import ansible
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import CollectError
from hlidskjalf_core.workspace import Workspace

CONNECT_SECONDS = 15
INTERPRETERS = (
    "python3 /usr/bin/python3 /usr/libexec/platform-python "
    "python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6"
)


def run(
    playbook: Traversable,
    workspace: Workspace,
    work: Path,
    credentials: Mapping[str, Credentials],
    *,
    parallel: int,
    seconds: float,
    cancel: threading.Event,
    tick: Callable[[], None],
) -> str:
    """Run a playbook to its end. Returns what Ansible complained about.

    `work` holds the files "limit", with one server per line, and "variables.json".
    """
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


def kind(message: str) -> str:
    """What sort of problem Ansible's message about a server describes."""
    message = message.lower()
    return next((name for name, signs in _KINDS if any(s in message for s in signs)), "unknown")
