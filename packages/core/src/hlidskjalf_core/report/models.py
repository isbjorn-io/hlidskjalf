# SPDX-License-Identifier: Apache-2.0
"""The content of a maintenance report, as saved in its raw form.

Every number is worked out by code from the protocol and the latest results.
Texts that an LLM drafts are never part of it.
"""

from __future__ import annotations

import datetime as dt
from typing import Literal

from pydantic import BaseModel, Field

from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.text import Text

# Raised when a field changes its meaning or goes away. New fields keep the number.
SCHEMA = 1

# What a change can be, and how it ended.
Kind = Literal["update", "block", "unblock", "merge_request", "direct"]
# untouched: not started because the change stopped before. open: the end is not known.
# interrupted: the server went away during the update. closed: a merge request closed in GitLab.
State = Literal["done", "failed", "interrupted", "cancelled", "closed", "open", "untouched"]


class Period(BaseModel):
    """From `start` up to, but not including, `end`."""

    start: dt.datetime
    end: dt.datetime

    def __contains__(self, moment: dt.datetime) -> bool:
        return self.start <= moment < self.end


class Change(BaseModel):
    """One server or one application, changed under one approval."""

    approval: str
    kind: Kind
    # The server or the cluster.
    place: str
    what: Text
    approved_by: str
    approved_at: dt.datetime
    production: bool
    started_at: dt.datetime | None = None
    finished_at: dt.datetime | None = None
    state: State
    reason: Text | None = None
    # Vulnerabilities that the change fixes, each once.
    fixed: list[str] = Field(default_factory=list)
    # Whether a later check found them gone. False: only the plan says so.
    confirmed: bool = False
    rebooted: bool = False
    # For a server that is a node of a cluster.
    node: str = ""
    cluster: str = ""
    url: str = ""


class Vulnerability(BaseModel):
    """One vulnerability that is still open, with everywhere it occurs."""

    id: str
    severity: str
    exploited: bool = False
    # The version that fixes it, or a restart. Neither: there is no fix yet.
    fix: str = ""
    reboot: bool = False
    title: str = ""
    packages: list[str] = Field(default_factory=list)
    places: list[str] = Field(default_factory=list)
    # At least one of the places can be reached from the internet.
    exposed: bool = False
    # Defused by a workaround on every place.
    mitigated: bool = False


class Attention(BaseModel):
    """Something that is not right now, apart from vulnerabilities."""

    place: str
    level: Level
    # The rule of the rating, or "node" for a node that this app left cordoned.
    area: str
    text: Text


class Unchecked(BaseModel):
    place: str
    area: str
    text: Text


class Server(BaseModel):
    name: str
    address: str = ""
    # Reachable from the internet, as marked in the inventory.
    exposed: bool = False
    system: str = ""
    kernel: str = ""
    level: Level
    reachable: bool = False
    collected_at: dt.datetime | None = None
    # When its vulnerabilities were last matched.
    matched_at: dt.datetime | None = None


class Cluster(BaseModel):
    name: str
    version: str = ""
    nodes: int = 0
    level: Level
    reachable: bool = False
    collected_at: dt.datetime | None = None
    matched_at: dt.datetime | None = None


class Summary(BaseModel):
    servers: int
    clusters: int
    # Servers and clusters by their overall level now.
    levels: dict[str, int]
    # Changes by how they ended.
    changes: dict[str, int]
    # Different vulnerabilities fixed in the period, and how many of them a later check confirmed.
    fixed: int
    confirmed: int
    # Different vulnerabilities open now, by severity, without the counted ones twice.
    open: dict[str, int]
    exploited: int
    unchecked: int


class Report(BaseModel):
    schema_version: int = SCHEMA
    workspace: str
    workspace_id: str
    production: bool
    period: Period
    created_at: dt.datetime
    summary: Summary
    done: list[Change]
    # As at `created_at`, not at the end of the period: older results are not kept.
    open: list[Vulnerability]
    attention: list[Attention]
    unchecked: list[Unchecked]
    servers: list[Server]
    clusters: list[Cluster]
    # The age of the vulnerability data that the open list is based on.
    database_at: dt.datetime | None = None
