# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import datetime as dt
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from hlidskjalf_core.cve.models import Gap

Scope = Literal["security", "all", "packages"]
# Why a vulnerability stays.
Reason = Literal[
    "no_update",  # the distribution has no fix
    "not_offered",  # there is a fix, but not in the package sources of the server
    "not_planned",  # there is an update, but it does not belong to this plan
    "held",  # the package is held on the server
    "hint",  # only another distribution knows about it
    "image",  # in a container image, which this app does not update
]


class Change(BaseModel):
    """What happens to one package."""

    model_config = ConfigDict(extra="ignore")

    action: Literal["install", "upgrade", "remove"]
    name: str
    arch: str
    # For dnf always with the epoch, as in "0:1.2-3.el9".
    old: str = ""
    new: str = ""
    # The package source it comes from.
    origin: str = ""
    # The source package: "openssl (3.0-1)" for apt, a file name for dnf.
    source: str = ""


class Skipped(BaseModel):
    """An update that exists and is not carried out."""

    model_config = ConfigDict(extra="ignore")

    name: str
    # held, phased (not rolled out to this server yet) or kept_back (needs a
    # removal, or its dependencies cannot be fulfilled).
    reason: str


class Cve(BaseModel):
    """One vulnerability in one source package."""

    id: str
    package: str
    severity: str = "UNKNOWN"
    exploited: bool = False
    reason: Reason | None = None


class Plan(BaseModel):
    """Everything an update would do on one server. Nothing of it has happened yet."""

    id: str
    host: str
    created_at: dt.datetime
    manager: str
    scope: Scope
    names: list[str] = Field(default_factory=list)
    # Whether packages may be removed to make updates possible.
    removals: bool = False
    changes: list[Change] = Field(default_factory=list)
    skipped: list[Skipped] = Field(default_factory=list)
    held: list[str] = Field(default_factory=list)
    # What the update fixes, what it fixes after a reboot, and what stays.
    fixed: list[Cve] = Field(default_factory=list)
    after_reboot: list[Cve] = Field(default_factory=list)
    remaining: list[Cve] = Field(default_factory=list)
    # False if the vulnerabilities could not be compared. Empty lists mean nothing then.
    compared: bool = False
    gaps: list[Gap] = Field(default_factory=list)
    # Why there is no plan. Then nothing can be carried out.
    problem: str = ""

    @property
    def executable(self) -> bool:
        return bool(self.changes) and not self.problem

    def question(self) -> dict[str, Any]:
        """What the worker needs to work out the same transaction again."""
        return self.model_dump(include={"manager", "scope", "names", "removals"})

    def approved(self) -> dict[str, Any]:
        """The part that the server compares and carries out."""
        if not self.executable:
            raise ValueError("this plan cannot be carried out")
        fields = {"action", "name", "arch", "old", "new"}
        changes = [change.model_dump(include=fields) for change in self.changes]
        return {"action": "update", **self.question(), "changes": changes}

    @property
    def removed(self) -> list[Change]:
        return [change for change in self.changes if change.action == "remove"]
