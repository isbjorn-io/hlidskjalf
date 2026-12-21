# SPDX-License-Identifier: Apache-2.0
"""Carries out an approval: one server after the other, and stops at the first problem."""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Literal

from hlidskjalf_core.change import approval as approvals
from hlidskjalf_core.change import jobs, preflight
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import End, Preflight
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.errors import ChangeError, HlidError
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import Workspace

BEGIN, PREFLIGHT, END = "begin", "preflight", "end"


@dataclass(frozen=True)
class Control:
    """How another thread can end a rollout. A started server is never cut off."""

    # Finish the current server and do not start another one.
    stop: threading.Event = field(default_factory=threading.Event)
    # The app closes. The job goes on without it and is looked up at the next start.
    leave: threading.Event = field(default_factory=threading.Event)

    def close(self) -> None:
        self.leave.set()
        self.stop.set()


@dataclass(frozen=True)
class Progress:
    host: str
    phase: Literal["checking", "checked", "updating"]
    preflight: Preflight | None = None
    status: jobs.Status | None = None


def run(
    workspace: Workspace,
    database: Database,
    approval: str,
    on_progress: Callable[[Progress], None],
    *,
    credentials: Mapping[str, Credentials] | None = None,
    control: Control | None = None,
) -> End:
    """Carry out an approval once. Whatever is left over afterwards needs a new one."""
    control = control or Control()
    with _alone(database):
        approved = approvals.valid(workspace, database, approval)
        waiting = {host for _, host in database.open_jobs()}
        for item in approved.items:
            if item.host in waiting:
                raise ChangeError(
                    "It is not known yet how an earlier update of {host} ended.", host=item.host
                )
        if not database.add_entry(approval, BEGIN, "", _now(), {}):
            raise ChangeError("This approval was used already.")
        end = End(state="failed", reason=Text("The app stopped because of an error."))
        try:
            end = _servers(
                workspace, database, approval, on_progress, credentials or {}, control, approved
            )
        finally:
            database.add_entry(approval, END, "", _now(), end.model_dump(mode="json"))
        return end


def _servers(workspace, database, approval, on_progress, credentials, control, approved) -> End:
    for item in approved.items:
        host, known = item.host, credentials.get(item.host)
        if control.stop.is_set():
            return End(state="cancelled", host=host)
        on_progress(Progress(host, "checking"))
        try:
            plan = plans.load(database, item.plan)
            if plan is None:
                raise ChangeError("The plan for {host} does not exist.", host=host)
            # The one from the approval may be a day old.
            fresh = preflight.check(
                workspace, database, plan, credentials=known, cancel=control.stop
            )
            if control.stop.is_set():
                return End(state="cancelled", host=host)
            database.add_entry(approval, PREFLIGHT, host, _now(), fresh.model_dump(mode="json"))
            on_progress(Progress(host, "checked", preflight=fresh))
            status = jobs.run(
                workspace,
                database,
                approval,
                host,
                fresh,
                lambda status, host=host: on_progress(Progress(host, "updating", status=status)),
                credentials=known,
                cancel=control.leave,
            )
        except HlidError as exc:
            params = {key: str(value) for key, value in exc.params.items()}
            return End(state="failed", host=host, reason=Text(exc.template, **params))
        if not status.finished and control.leave.is_set():
            return End(state="left", host=host)
        if status.state != "done":
            reason = Text(
                "The update of {host} ended with “{state}”: {reason}",
                host=host,
                state=status.state,
                reason=status.reason or status.exit_code or "?",
            )
            return End(state="failed", host=host, reason=reason)
    return End(state="done")


@contextlib.contextmanager
def _alone(database: Database) -> Iterator[None]:
    """One rollout per workspace, even with the app open twice. Ends with the process."""
    path = database.path.with_name(database.path.name + ".rollout")
    with path.open("w") as file:
        path.chmod(0o600)
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ChangeError("Another update is running in this workspace.") from exc
        yield


def running(database: Database) -> bool:
    try:
        with _alone(database):
            return False
    except ChangeError:
        return True


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
