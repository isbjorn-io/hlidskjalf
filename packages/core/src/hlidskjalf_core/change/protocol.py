# SPDX-License-Identifier: Apache-2.0
"""Reads what the database recorded about approvals and what became of them."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import Approval, End, FollowUp, Plan, Preflight
from hlidskjalf_core.storage import (
    APPROVAL,
    BEGIN,
    END,
    FOLLOW_UP,
    PREFLIGHT,
    REBOOT,
    REBOOTED,
    RESULT,
    START,
    UNBLOCK,
    Database,
)
from hlidskjalf_core.text import Text


@dataclass
class ServerRecord:
    host: str
    plan: str
    # From the approval, and from right before the update.
    approved: Preflight
    preflight: Preflight | None = None
    job: str = ""
    started_at: dt.datetime | None = None
    finished_at: dt.datetime | None = None
    # untouched: no job was started. open: the end is not known. Else as in jobs.Status.
    state: str = "untouched"
    reason: str = ""
    exit_code: int | None = None
    # Whether a restart was approved, when it was started, and when the server was back.
    reboot: bool = False
    reboot_at: dt.datetime | None = None
    rebooted_at: dt.datetime | None = None
    # The boot that the restart was to end.
    boot: str = ""
    follow_up: FollowUp | None = None
    # Whether blocks of kernel modules were undone after the update, and if not, why.
    unblocked: bool | None = None
    unblock_reason: Text | None = None

    @property
    def unfinished(self) -> bool:
        """Something ran there, and nobody has looked at the server since."""
        return self.state in ("done", "failed", "interrupted") and self.follow_up is None

    def load_plan(self, database: Database) -> Plan | None:
        return plans.load(database, self.plan)

    def output(self, database: Database) -> str:
        return (database.job_result(self.job) or {}).get("output", "") if self.job else ""


@dataclass
class Record:
    approval: Approval
    began_at: dt.datetime | None = None
    ended_at: dt.datetime | None = None
    # None without an end: not started, still running, or the app was cut off.
    end: End | None = None
    servers: list[ServerRecord] = field(default_factory=list)


def records(database: Database) -> list[Record]:
    """All approvals, newest first."""
    found = [record(database, name) for name in database.approvals()]
    return [entry for entry in found if entry]


def unfinished(database: Database) -> bool:
    """Whether something happened on a server that nobody has followed to its end."""
    return bool(database.open_jobs()) or any(
        server.unfinished for entry in records(database) for server in entry.servers
    )


def record(database: Database, name: str) -> Record | None:
    result: Record | None = None
    servers: dict[str, ServerRecord] = {}
    for kind, host, moment, payload in database.entries(name):
        if kind == APPROVAL:
            approval = Approval.model_validate(payload)
            servers = {
                i.host: ServerRecord(i.host, i.plan, i.preflight, reboot=i.reboot)
                for i in approval.items
            }
            result = Record(approval, servers=list(servers.values()))
        elif result is None:
            return None
        elif kind == BEGIN:
            result.began_at = moment
        elif kind == END:
            result.ended_at, result.end = moment, End.model_validate(payload)
        elif host in servers:
            _add(servers[host], kind, moment, payload)
    return result


def _add(server: ServerRecord, kind: str, moment: dt.datetime, payload: dict[str, Any]) -> None:
    if kind == PREFLIGHT:
        server.preflight = Preflight.model_validate(payload)
    elif kind == START:
        server.job, server.started_at, server.state = payload["job"], moment, "open"
    elif kind == RESULT:
        server.finished_at, server.state = moment, payload["state"]
        server.reason, server.exit_code = payload["reason"], payload["exit_code"]
    elif kind == REBOOT:
        server.reboot_at, server.boot = moment, payload["boot"]
    elif kind == REBOOTED:
        server.rebooted_at = moment
    elif kind == FOLLOW_UP:
        server.follow_up = FollowUp.model_validate(payload)
    elif kind == UNBLOCK:
        server.unblocked = payload["done"]
        server.unblock_reason = payload["reason"] and Text.model_validate(payload["reason"])
