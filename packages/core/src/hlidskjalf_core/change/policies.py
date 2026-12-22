# SPDX-License-Identifier: Apache-2.0
"""policies.yaml: what must not be changed, or only at certain times.

The file is optional and written by hand. A mistake in it is an error and never
ignored, because a lock without effect is worse than an update that waits.
Days and times are those of the computer the app runs on.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from hlidskjalf_core import inventory
from hlidskjalf_core.errors import HlidError, WorkspaceError
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.workspace import Name, Workspace, _invalid

POLICIES_FILE = "policies.yaml"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

Pattern = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9*?][A-Za-z0-9+._*?-]*$")]
Clock = Annotated[str, StringConstraints(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]


class _Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Names of servers, groups or clusters, or "all".
    hosts: list[Name] = Field(min_length=1)
    reason: Name
    # The last day on which the rule applies.
    until: dt.date | None = None

    def active(self, today: dt.date) -> bool:
        return self.until is None or today <= self.until


class Lock(_Rule):
    """No changes at all."""


class Hold(_Rule):
    packages: list[Pattern] = Field(min_length=1)


class Window(_Rule):
    """Changes may only start in here. Without any window they may always start."""

    days: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] = Field(
        default_factory=lambda: list(DAYS), min_length=1
    )
    start: Clock
    # Before or equal to the start: it ends on the next day.
    end: Clock

    def contains(self, moment: dt.datetime) -> bool:
        clock, day = moment.strftime("%H:%M"), DAYS[moment.weekday()]
        if self.start < self.end:
            return day in self.days and self.start <= clock < self.end
        before = DAYS[(moment.weekday() - 1) % 7]
        return (day in self.days and clock >= self.start) or (
            before in self.days and clock < self.end
        )

    def __str__(self) -> str:
        return f"{', '.join(self.days)} {self.start}–{self.end}"


class Risk(_Rule):
    """Vulnerabilities that somebody has decided to live with."""

    cves: list[Name] = Field(min_length=1)


class ModuleWorkaround(BaseModel):
    """An own addition to the list of vulnerabilities that a blocked kernel module prevents."""

    model_config = ConfigDict(extra="forbid")

    cve: Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]
    # As /proc/modules calls it, which never contains a "-".
    module: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_]*$")]
    source: Name


class Policies(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    locks: list[Lock] = Field(default_factory=list)
    held_packages: list[Hold] = Field(default_factory=list)
    maintenance_windows: list[Window] = Field(default_factory=list)
    accepted_risks: list[Risk] = Field(default_factory=list)
    module_workarounds: list[ModuleWorkaround] = Field(default_factory=list)

    @property
    def rules(self) -> list[_Rule]:
        return [
            *self.locks,
            *self.held_packages,
            *self.maintenance_windows,
            *self.accepted_risks,
        ]


@dataclass(frozen=True)
class HostPolicies:
    """The rules that apply to one server today."""

    locks: tuple[Lock, ...] = ()
    holds: tuple[Hold, ...] = ()
    windows: tuple[Window, ...] = ()
    risks: tuple[Risk, ...] = ()
    # Locks and holds that have ended. The user should know that they no longer protect.
    ended: tuple[_Rule, ...] = ()
    # Names in the file that are neither a server nor a group, for example after a typo.
    unknown: tuple[str, ...] = ()

    def open_at(self, moment: dt.datetime) -> bool:
        """Whether changes are allowed at this time. Without a window they always are."""
        return not self.windows or any(w.contains(moment.astimezone()) for w in self.windows)

    def held_packages(self) -> list[str]:
        return sorted({pattern for hold in self.holds for pattern in hold.packages})

    def held(self, package: str) -> Hold | None:
        for hold in self.holds:
            if any(fnmatchcase(package, pattern) for pattern in hold.packages):
                return hold
        return None

    def accepted(self, cve: str) -> str:
        """The reason why this vulnerability is accepted, or an empty text."""
        return next((risk.reason for risk in self.risks if cve in risk.cves), "")


def load(workspace: Workspace) -> Policies:
    path = workspace.root / POLICIES_FILE
    if not path.exists() and not path.is_symlink():
        return Policies(version=1)
    data = YamlFile(path).data
    if not isinstance(data, dict):
        raise WorkspaceError("{path} must contain key-value pairs.", path=path)
    version = data.get("version")
    if isinstance(version, int) and version > 1:
        raise WorkspaceError("{path} was written by a newer version of Hlidskjalf.", path=path)
    try:
        return Policies.model_validate(data)
    except ValidationError as exc:
        raise _invalid(path, exc) from exc


def _clusters(workspace: Workspace) -> set[str]:
    """Clusters are named like servers. A broken list is reported where the clusters are."""
    from hlidskjalf_core.cluster import clusters

    try:
        return {cluster.name for cluster in clusters.load(workspace)}
    except HlidError:
        return set()


def for_host(workspace: Workspace, host: str, now: dt.datetime | None = None) -> HostPolicies:
    """The rules for a server, or for a cluster by its name."""
    policies = load(workspace)
    if not policies.rules:
        return HostPolicies()
    known = inventory.read_hosts(workspace)
    names = {"all", *(entry.name for entry in known)} | {g for entry in known for g in entry.groups}
    names |= _clusters(workspace)
    own = {"all", host} | {g for entry in known if entry.name == host for g in entry.groups}
    today = (now or dt.datetime.now(dt.UTC)).astimezone().date()

    def applying(rules: list) -> tuple:
        return tuple(r for r in rules if r.active(today) and own.intersection(r.hosts))

    return HostPolicies(
        locks=applying(policies.locks),
        holds=applying(policies.held_packages),
        windows=applying(policies.maintenance_windows),
        risks=applying(policies.accepted_risks),
        ended=tuple(
            rule
            for rule in [*policies.locks, *policies.held_packages]
            if not rule.active(today) and own.intersection(rule.hosts)
        ),
        unknown=tuple(sorted({n for rule in policies.rules for n in rule.hosts} - names)),
    )
