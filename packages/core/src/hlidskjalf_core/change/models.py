# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from hlidskjalf_core.cve.models import Gap
from hlidskjalf_core.nodes.models import NodeRef
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.text import Text

# In the order they are shown.
CHECKS = (
    "reachable",
    "rights",
    "plan",
    "lock",
    "window",
    "held",
    "package_data",
    "busy",
    "packages",
    "space",
    "services",
    "backup",
    "automation",
)
PREFLIGHT_AGE = dt.timedelta(minutes=15)
# What is compared after an update, in the order it is shown.
FOLLOW_UPS = (
    "reachable",
    "packages",
    "reboot",
    "services",
    "ports",
    "containers",
    "config_files",
    "rating",
    "cves",
)
# Without these nobody knows whether the server is fine, so the next one has to wait.
NEEDED = ("reachable", "packages", "reboot", "services", "workaround")
# Blocking a kernel module changes no packages, so other things matter.
MODULE_CHECKS = ("reachable", "rights", "plan", "lock", "window", "busy", "services", "module")
APPROVAL_AGE = dt.timedelta(hours=24)

Scope = Literal["security", "all", "packages"]
# Why a vulnerability stays.
Reason = Literal[
    "no_update",  # the distribution has no fix
    "not_offered",  # there is a fix, but not in the package sources of the server
    "not_planned",  # there is an update, but it does not belong to this plan
    "held",  # the package is held, on the server or in policies.yaml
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
    # held (on the server), excluded (held in policies.yaml), phased (not rolled out
    # to this server yet) or kept_back (needs a removal, or its dependencies cannot
    # be fulfilled).
    reason: str


class Cve(BaseModel):
    """One vulnerability in one source package."""

    id: str
    package: str
    severity: str = "UNKNOWN"
    exploited: bool = False
    reason: Reason | None = None
    # Why this risk is accepted in policies.yaml, empty if it is not.
    accepted: str = ""
    # The blocked kernel module that prevents it.
    workaround: str = ""


class ModuleBlock(BaseModel):
    """A kernel module that is blocked, or no longer, because of these vulnerabilities."""

    name: str
    cves: list[str]
    # What does not work without the module.
    effects: list[Text] = Field(default_factory=list)


class Plan(BaseModel):
    """Everything a change would do on one server. Nothing of it has happened yet."""

    id: str
    host: str
    created_at: dt.datetime
    manager: str
    action: Literal["update", "block", "unblock"] = "update"
    scope: Scope
    names: list[str] = Field(default_factory=list)
    # Whether packages may be removed to make updates possible.
    removals: bool = False
    # Packages held in policies.yaml when the plan was made.
    exclude: list[str] = Field(default_factory=list)
    changes: list[Change] = Field(default_factory=list)
    skipped: list[Skipped] = Field(default_factory=list)
    held: list[str] = Field(default_factory=list)
    # Bytes to download, and that are used in addition afterwards. None if unknown.
    download: int | None = None
    extra: int | None = None
    # Why the package data on the server may be outdated.
    refresh_problem: str = ""
    # What the update fixes, what it fixes after a reboot, and what stays.
    fixed: list[Cve] = Field(default_factory=list)
    after_reboot: list[Cve] = Field(default_factory=list)
    remaining: list[Cve] = Field(default_factory=list)
    # False if the vulnerabilities could not be compared. Empty lists mean nothing then.
    compared: bool = False
    gaps: list[Gap] = Field(default_factory=list)
    # What is blocked or unblocked, if the plan is about that and not about packages.
    modules: list[ModuleBlock] = Field(default_factory=list)
    # Blocks to undo after an update, once the server runs the fixed kernel.
    unblock: list[ModuleBlock] = Field(default_factory=list)
    # Why there is no plan. Then nothing can be carried out.
    problem: str = ""
    # The node of a cluster that the server is. Then it is drained before the update.
    node: NodeRef | None = None

    @property
    def executable(self) -> bool:
        wanted = self.changes if self.action == "update" else self.modules
        return bool(wanted) and not self.problem

    @property
    def checks(self) -> tuple[str, ...]:
        """What has to be looked at before it is carried out."""
        if self.action != "update":
            return MODULE_CHECKS
        return (*CHECKS, "node") if self.node else CHECKS

    def question(self) -> dict[str, Any]:
        """What the worker needs to work out the same transaction again."""
        return self.model_dump(include={"manager", "scope", "names", "removals", "exclude"})

    def approved(self) -> dict[str, Any]:
        """The part that the server compares and carries out."""
        if not self.executable:
            raise ValueError("this plan cannot be carried out")
        if self.action != "update":
            return {"action": self.action, "modules": module_names(self.modules)}
        fields = {"action", "name", "arch", "old", "new"}
        changes = [change.model_dump(include=fields) for change in self.changes]
        return {"action": "update", **self.question(), "changes": changes}

    @property
    def removed(self) -> list[Change]:
        return [change for change in self.changes if change.action == "remove"]


def module_names(modules: list[ModuleBlock]) -> list[dict[str, Any]]:
    """The part of it that the worker needs."""
    return [module.model_dump(include={"name", "cves"}) for module in modules]


class Result(StrEnum):
    PASSED = "passed"
    WARNING = "warning"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"
    # Only after an update: something is wrong since then.
    FAILED = "failed"


class Check(BaseModel):
    """One thing that was looked at before or after an update."""

    name: str
    result: Result
    text: Text


class Unit(BaseModel):
    """A service, socket or timer that is active, or any unit that is broken."""

    broken: bool = False
    # "enabled", "static" and so on, as systemd calls it.
    file: str = ""
    # How often systemd restarted it without being asked to.
    restarts: int = 0
    # Sockets and timers that start it.
    triggers: list[str] = Field(default_factory=list)


class ContainerLook(BaseModel):
    state: str
    health: str = ""
    policy: str = ""


class Look(BaseModel):
    """The state of a server at one moment, as far as it is compared. None: not known."""

    at: dt.datetime
    boot: str
    system: str = ""
    units: dict[str, Unit] | None = None
    # New or replaced versions of configuration files, with the time they were put there.
    config_files: dict[str, int] | None = None
    ports: list[str] | None = None
    ports_complete: bool = True
    containers: dict[str, ContainerLook] | None = None
    containers_complete: bool = True
    levels: dict[str, Level] = Field(default_factory=dict)


class Preflight(BaseModel):
    """What speaks against carrying out a plan now."""

    plan: str
    host: str
    checked_at: dt.datetime
    checks: list[Check]
    # What the state after the update is compared with.
    before: Look | None = None

    @property
    def blocked(self) -> list[Check]:
        return [check for check in self.checks if check.result is Result.BLOCKED]

    @property
    def open(self) -> list[Check]:
        """What has to be shown with the approval."""
        return [c for c in self.checks if c.result in (Result.WARNING, Result.UNKNOWN)]

    def allows(self, plan: Plan, now: dt.datetime) -> bool:
        """Only this plan, only shortly afterwards, and only if everything was looked at."""
        return (
            self.plan == plan.id
            and self.host == plan.host
            and dt.timedelta() <= now - self.checked_at <= PREFLIGHT_AGE
            and {check.name for check in self.checks} == set(plan.checks)
            and not self.blocked
        )

    def added_since(self, earlier: Preflight, also: Iterable[Check] = ()) -> list[Check]:
        """Open points that were not shown before. A different amount is not a new point.

        `also` are points that were shown elsewhere in the same approval.
        """
        known = {_point(check) for check in (*earlier.open, *also)}
        return [check for check in self.open if _point(check) not in known]


def _point(check: Check) -> tuple[str, str, tuple[str, ...]]:
    words = (f"{k}={v}" for k, v in check.text.params.items() if not isinstance(v, int | float))
    return check.name, check.text.template, tuple(sorted(words))


class ApprovedPlan(BaseModel):
    plan: str
    host: str
    # What the user was shown.
    preflight: Preflight
    # Restart the server after the update.
    reboot: bool = False


class FollowUp(BaseModel):
    """What became of a server after an update."""

    plan: str
    host: str
    checked_at: dt.datetime
    rebooted: bool
    checks: list[Check]

    @property
    def problems(self) -> list[Check]:
        """Why the next server must not start."""
        return [
            check
            for check in self.checks
            if check.result is Result.FAILED
            or (check.result is Result.UNKNOWN and check.name in NEEDED)
        ]

    @property
    def passed(self) -> bool:
        names = {check.name for check in self.checks} - {"workaround"}
        return not self.problems and names == set(FOLLOW_UPS)


class Approval(BaseModel):
    """The decision of a user about exactly these plans, in this order."""

    id: str
    workspace: str
    name: str
    production: bool
    user: str
    approved_at: dt.datetime
    items: list[ApprovedPlan]

    def in_time(self, now: dt.datetime) -> bool:
        return dt.timedelta() <= now - self.approved_at <= APPROVAL_AGE


class End(BaseModel):
    """How carrying out an approval ended.

    done: every server is finished.
    failed: stopped at `host`, the ones after it were not touched.
    cancelled: by the user, before anything happened on `host`.
    left: the app was closed while `host` was being updated or checked.
    """

    state: Literal["done", "failed", "cancelled", "left"]
    host: str = ""
    reason: Text | None = None
