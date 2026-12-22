# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import datetime as dt
from typing import Literal

from pydantic import BaseModel, Field

from hlidskjalf_core.cluster.models import Owner
from hlidskjalf_core.cve.models import Gap
from hlidskjalf_core.gitops.models import APPROVAL_AGE, MergePreflight, Vulnerability
from hlidskjalf_core.text import Text

# In the order they are shown.
CHECKS = ("cluster", "owner", "policies", "window", "rights", "state", "diff")
KUBECTL, HELM = "kubectl", "helm"
IMAGE, CHART = "image", "chart"


class Workload(BaseModel):
    kind: str
    namespace: str
    name: str

    def __str__(self) -> str:
        return f"{self.kind} {self.namespace}/{self.name}"


class DirectPlan(BaseModel):
    """A new image or chart version, changed directly in the cluster."""

    id: str
    cluster: str
    cluster_id: str
    created_at: dt.datetime
    app: str
    owner: Owner
    way: Literal["kubectl", "helm"]
    change: Literal["image", "chart"] = IMAGE
    # The image that runs, and the new one. For a chart: its old and new version.
    image: str = ""
    target: str
    platform: str = ""
    # kubectl: the workload and the patch, without the resourceVersion.
    workload: Workload | None = None
    patch: dict = Field(default_factory=dict)
    # helm: release as namespace/name, chart, its version now, where it comes from,
    # and the values that are set. Only paths and tags, never values of the release.
    release: str = ""
    chart: str = ""
    version: str = ""
    source: str = ""
    revision: int = 0
    values: list[str] = Field(default_factory=list)
    # The workloads that roll out because of the change.
    workloads: list[Workload] = Field(default_factory=list)
    diff: str = ""
    # Secrets in the release. Their contents are neither shown nor compared.
    secrets: list[str] = Field(default_factory=list)
    hooks: list[str] = Field(default_factory=list)
    fixed: list[Vulnerability] = Field(default_factory=list)
    remaining: list[Vulnerability] = Field(default_factory=list)
    added: list[Vulnerability] = Field(default_factory=list)
    compared: bool = False
    gaps: list[Gap] = Field(default_factory=list)
    problem: Text | None = None

    @property
    def executable(self) -> bool:
        return self.problem is None and bool(self.diff)

    @property
    def checks(self) -> tuple[str, ...]:
        return CHECKS

    @property
    def namespace(self) -> str:
        if self.workload:
            return self.workload.namespace
        return self.release.split("/", 1)[0]

    @property
    def release_name(self) -> str:
        return self.release.split("/", 1)[-1]


class DirectApproval(BaseModel):
    id: str
    workspace: str
    name: str
    production: bool
    user: str
    approved_at: dt.datetime
    plan: str
    cluster: str
    preflight: MergePreflight

    def in_time(self, now: dt.datetime) -> bool:
        return dt.timedelta() <= now - self.approved_at <= APPROVAL_AGE


class Applied(BaseModel):
    """The change was sent to the cluster."""

    revision: int = 0


class Rollout(BaseModel):
    """How far the workloads got. Kept at the end of the waiting, good or bad."""

    ready: bool
    # For each workload, as "Deployment web/shop: 2 of 2 updated, 2 available".
    states: list[Text] = Field(default_factory=list)
    problem: Text | None = None


class DirectEnd(BaseModel):
    """done: rolled out and the new image runs. failed and cancelled: see reason."""

    state: Literal["done", "failed", "cancelled"]
    reason: Text | None = None
