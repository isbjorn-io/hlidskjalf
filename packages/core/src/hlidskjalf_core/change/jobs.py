# SPDX-License-Identifier: Apache-2.0
"""Starts jobs on servers and follows them until they are finished.

A job is saved in the local database before it is sent. After a crash of the
app or a lost connection `resume` therefore finds it again.

Jobs only start with an approval, see approval.py. To carry one out, use
rollout.py. It also takes care of the order and stops at the first problem.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import tempfile
import threading
import time
import uuid
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from hlidskjalf_core import playbook, redact
from hlidskjalf_core.change import approval as approvals
from hlidskjalf_core.change import worker
from hlidskjalf_core.change.models import Preflight
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace

ASK_SECONDS = 90
POLL_SECONDS = 3
# How long a server may be silent before following is given up. The job stays
# open and is looked up again with the next `resume`.
PATIENCE_SECONDS = 600

# The server refused the job, so nothing was changed.
REFUSED = ("busy", "denied", "invalid", "unsupported", "not_started")
FINISHED = (*worker.FINAL, *REFUSED, "lost")
# Parts of an answer that are free text, which may contain anything.
TEXTS = ("reason", "problem", "refresh_problem", "broken", "conflicts", "unchecked")


@dataclass(frozen=True)
class Status:
    """What is known about a job.

    running, done, failed, interrupted: as the server reports it.
    busy, denied, invalid, unsupported, not_started: nothing was changed.
    unreachable: the server does not answer, the job may be running.
    outdated: the plan is no longer what would happen, so nothing was changed.
    lost: the job was running, but the server does not know it any more.
    """

    host: str
    id: str
    state: str
    reason: str = ""
    exit_code: int | None = None
    output: str = ""

    @property
    def finished(self) -> bool:
        return self.state in FINISHED


def run(
    workspace: Workspace,
    database: Database,
    approval: str,
    host: str,
    preflight: Preflight,
    on_status: Callable[[Status], None],
    *,
    credentials: Credentials | None = None,
    cancel: threading.Event | None = None,
) -> Status:
    """Carry out exactly the approved plan. Cancelling only stops watching, never the job."""
    plan = approvals.plan_for(workspace, database, approval, host, preflight)
    job = {"id": uuid.uuid4().hex, "plan": plan.id, **plan.approved()}
    if not database.add_job(job["id"], host, dt.datetime.now(dt.UTC), job, approval):
        raise ChangeError("This approval was used already.")
    answer = _ask(workspace, host, {"command": "start", "job": job}, credentials)
    return _follow(
        workspace, database, host, job["id"], answer, on_status, credentials, cancel, starting=True
    )


def resume(
    workspace: Workspace,
    database: Database,
    on_status: Callable[[Status], None],
    *,
    credentials: Mapping[str, Credentials] | None = None,
    cancel: threading.Event | None = None,
) -> list[Status]:
    """Look up all jobs whose end is not known yet, and follow them to it."""
    cancel = cancel or threading.Event()
    found = []
    for name, host in database.open_jobs():
        if cancel.is_set():
            break
        known = (credentials or {}).get(host)
        answer = _ask(workspace, host, {"command": "status", "id": name}, known)
        found.append(_follow(workspace, database, host, name, answer, on_status, known, cancel))
    return found


def _follow(
    workspace: Workspace,
    database: Database,
    host: str,
    name: str,
    answer: dict[str, Any],
    on_status: Callable[[Status], None],
    credentials: Credentials | None,
    cancel: threading.Event | None,
    *,
    starting: bool = False,
) -> Status:
    """`answer` is the first one, and `starting` says that it belongs to the start."""
    cancel = cancel or threading.Event()
    seen, output, offset = database.job_seen(name), b"", 0
    silent_since = None
    while True:
        state = answer["state"]
        if state == "locked" or (state in REFUSED and not starting):
            # Only the question was refused. The job itself may well be running.
            state = "unreachable"
        elif state == "unknown":
            state = "lost" if seen else "not_started"
        elif "offset" in answer:
            if not seen:
                database.mark_job_seen(name)
                seen = True
            output += zlib.decompress(base64.b64decode(answer["output"]))
            offset = answer["offset"]
        status = Status(
            host,
            name,
            state,
            redact.clean(str(answer.get("reason") or ""), credentials),
            answer.get("exit_code"),
            redact.clean(output.decode("utf-8", "replace"), credentials),
        )
        on_status(status)
        if status.finished and not answer.get("more"):
            result = {
                key: value for key, value in vars(status).items() if key not in ("host", "id")
            }
            database.finish_job(name, dt.datetime.now(dt.UTC), result)
            if state in worker.FINAL:
                # Saved here, so the server does not need to keep it.
                _ask(workspace, host, {"command": "forget", "id": name}, credentials)
            return status
        if state == "unreachable":
            silent_since = silent_since or time.monotonic()
            if time.monotonic() - silent_since > PATIENCE_SECONDS:
                return status
        else:
            silent_since = None
        if cancel.wait(0 if answer.get("more") else POLL_SECONDS):
            return status
        request = {"command": "status", "id": name, "offset": offset}
        answer, starting = _ask(workspace, host, request, credentials), False


def _ask(
    workspace: Workspace,
    host: str,
    request: dict[str, Any],
    credentials: Credentials | None,
    *,
    seconds: int = ASK_SECONDS,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    """One request to the worker. Without an answer the state is "unreachable".

    `cancel` is only for requests that may be cut off. A start should get its answer.
    """
    with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
        work = Path(folder)
        (work / "launcher.sh").write_text(launcher(request), encoding="utf-8")
        (work / "limit").write_text(host + "\n", encoding="utf-8")
        variables = {
            "hlid_launcher": str(work / "launcher.sh"),
            "hlid_results": str(work),
            "hlid_timeout": seconds,
        }
        (work / "variables.json").write_text(json.dumps(variables), encoding="utf-8")
        problem = playbook.run(
            resources.files(__package__).joinpath("change.yml"),
            workspace,
            work,
            {host: credentials} if credentials else {},
            parallel=1,
            seconds=seconds + playbook.CONNECT_SECONDS + 30,
            cancel=cancel or threading.Event(),
            tick=lambda: None,
        )
        try:
            answer = json.loads((work / "answer.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            answer = None
    if answer is None:
        found = {"state": "unreachable", "reason": problem or "Ansible did not report a result"}
    else:
        found = _read(answer)
    for key in TEXTS:
        if isinstance(found.get(key), str):
            found[key] = redact.clean(found[key], credentials)
    return found


def _read(answer: dict[str, Any]) -> dict[str, Any]:
    message = str(answer.get("msg") or "")
    # Login scripts may print something first.
    _, found, text = str(answer.get("stdout") or "").rpartition(worker.MARKER)
    if found:
        try:
            return json.JSONDecoder().raw_decode(text)[0]
        except ValueError:
            return {"state": "unreachable", "reason": "unreadable answer"}
    details = str(answer.get("stderr") or "").strip() or message
    if not answer.get("unreachable") and (
        "sudo:" in details or playbook.kind(message) == "sudo" or answer.get("rc") == NO_ROOT
    ):
        return {"state": "denied", "reason": details[-500:]}
    if answer.get("rc") == NO_PYTHON:
        return {"state": "unsupported", "reason": "Python 3.6 or newer is required"}
    return {"state": "unreachable", "reason": " ".join(details.split())[-500:]}


NO_PYTHON = 97
NO_ROOT = 98


def launcher(request: dict[str, Any]) -> str:
    """A shell script that passes the worker and the request to Python as root.

    They go through standard input, because sudo writes command lines to the log.
    """
    payload = base64.b64encode(zlib.compress(json.dumps([_source(), request]).encode(), 9)).decode()
    return (
        'if [ "$(id -u)" = 0 ]; then r=; else\n'
        f"command -v sudo >/dev/null 2>&1 || exit {NO_ROOT}\n"
        "r='sudo -n'; fi\n"
        f"for c in {playbook.INTERPRETERS}; do\n"
        'p=$(command -v "$c" 2>/dev/null) || continue\n'
        "\"$p\" -c 'import sys; sys.exit(sys.version_info[:2] < (3, 6))' "
        ">/dev/null 2>&1 || continue\n"
        "exec $r \"$p\" - <<'HLID'\n"
        "import base64, json, zlib\n"
        f"SOURCE, REQUEST = json.loads(zlib.decompress(base64.b64decode('{payload}')).decode())\n"
        "exec(compile(SOURCE, 'worker.py', 'exec'))\n"
        "HLID\n"
        "done\n"
        f"exit {NO_PYTHON}\n"
    )


def _source() -> str:
    return resources.files(__package__).joinpath("worker.py").read_text(encoding="utf-8")
