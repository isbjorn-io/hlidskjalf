# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import datetime as dt
from typing import Literal

from pydantic import BaseModel, Field

from hlidskjalf_core.change.models import Check, Result
from hlidskjalf_core.cluster.models import Owner, Place
from hlidskjalf_core.cve.models import Gap
from hlidskjalf_core.text import Text

# In the order they are shown.
CHECKS = ("cluster", "owner", "rights", "file", "branch", "gitops")
CHECKS_TO_REUSE = ("cluster", "owner", "merge_request")
PREFLIGHT_AGE = dt.timedelta(minutes=15)
APPROVAL_AGE = dt.timedelta(hours=24)


class Edit(BaseModel):
    """One line that changes."""

    line: int
    old: str
    new: str


class FileEdit(BaseModel):
    path: str
    # The last commit that changed the file when the plan was made.
    last_commit_id: str
    edits: list[Edit]


class Vulnerability(BaseModel):
    id: str
    package: str
    severity: str = "UNKNOWN"


class Reuse(BaseModel):
    """An open merge request that makes the same change already."""

    iid: int
    title: str
    url: str = ""
    author: str = ""


class ImagePlan(BaseModel):
    """A new version of an image, written into the repository the application comes from."""

    id: str
    cluster: str
    cluster_id: str
    created_at: dt.datetime
    app: str
    # The object of ArgoCD or Flux that deploys the application, and where from.
    owner: Owner
    place: Place
    image: str
    target: str
    platform: str = ""
    # The repository as host/group/project, and the branch that is deployed.
    repo: str
    branch: str = ""
    files: list[FileEdit] = Field(default_factory=list)
    diff: str = ""
    # The branch the app would create.
    source_branch: str = ""
    reuse: Reuse | None = None
    fixed: list[Vulnerability] = Field(default_factory=list)
    remaining: list[Vulnerability] = Field(default_factory=list)
    added: list[Vulnerability] = Field(default_factory=list)
    # False if the vulnerabilities could not be compared. Empty lists mean nothing then.
    compared: bool = False
    gaps: list[Gap] = Field(default_factory=list)
    # Other clusters that deploy from the same place, and are changed by the same merge.
    clusters: list[str] = Field(default_factory=list)
    problem: Text | None = None

    @property
    def host(self) -> str:
        return self.repo.split("/", 1)[0]

    @property
    def project(self) -> str:
        return self.repo.split("/", 1)[1]

    @property
    def executable(self) -> bool:
        return (bool(self.files) or self.reuse is not None) and self.problem is None

    @property
    def checks(self) -> tuple[str, ...]:
        return CHECKS_TO_REUSE if self.reuse else CHECKS


class MergePreflight(BaseModel):
    plan: str
    cluster: str
    checked_at: dt.datetime
    checks: list[Check]

    @property
    def blocked(self) -> list[Check]:
        return [check for check in self.checks if check.result is Result.BLOCKED]

    @property
    def open(self) -> list[Check]:
        return [c for c in self.checks if c.result in (Result.WARNING, Result.UNKNOWN)]

    def allows(self, plan: ImagePlan, now: dt.datetime) -> bool:
        return (
            self.plan == plan.id
            and self.cluster == plan.cluster
            and dt.timedelta() <= now - self.checked_at <= PREFLIGHT_AGE
            and [check.name for check in self.checks] == list(plan.checks)
            and not self.blocked
        )

    def added_since(self, earlier: MergePreflight) -> list[Check]:
        known = {(check.name, check.text.template) for check in earlier.open}
        return [check for check in self.open if (check.name, check.text.template) not in known]


class MergeApproval(BaseModel):
    id: str
    workspace: str
    name: str
    production: bool
    user: str
    approved_at: dt.datetime
    plan: str
    cluster: str
    # What the user was shown.
    preflight: MergePreflight

    def in_time(self, now: dt.datetime) -> bool:
        return dt.timedelta() <= now - self.approved_at <= APPROVAL_AGE


class Opened(BaseModel):
    iid: int
    url: str = ""
    branch: str
    reused: bool = False


class Written(BaseModel):
    """What the merge request changes, compared with the plan right after it was opened."""

    as_planned: bool
    files: list[str]
    reason: Text | None = None


class FollowUp(BaseModel):
    """Whether the vulnerabilities are gone once the new image runs."""

    checked_at: dt.datetime
    gone: list[str]
    still: list[str]
    added: list[str]

    @property
    def passed(self) -> bool:
        return not self.still


class MergeEnd(BaseModel):
    """done: rolled out and checked. closed: by somebody in GitLab. failed: see reason."""

    state: Literal["done", "closed", "failed"]
    reason: Text | None = None
