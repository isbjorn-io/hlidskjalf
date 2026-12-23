# SPDX-License-Identifier: Apache-2.0
"""What is kept about a cluster: everything that is wrong, and how much was looked at."""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field

from hlidskjalf_core.text import Text

# In a broken cluster there can be thousands. More would not help anybody.
KEPT = 500


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Node(_Model):
    name: str
    # None: the node has stopped reporting.
    ready: bool | None = None
    # Conditions such as "DiskPressure" that are present.
    pressure: list[str] = Field(default_factory=list)
    cordoned: bool = False
    control_plane: bool = False
    version: str = ""
    system: str = ""
    kernel: str = ""
    architecture: str = ""
    # As in nodeInfo, for example "linux".
    os: str = ""
    # Addresses and host name as the node reports them, to find it in the inventory.
    addresses: list[str] = Field(default_factory=list)
    # The first address of each kind, to reach the node by SSH.
    internal: str = ""
    external: str = ""


class Workload(_Model):
    """A Deployment, StatefulSet or DaemonSet with too few pods."""

    kind: str
    name: str
    available: int
    wanted: int


class PodProblem(_Model):
    # A name of the rule for pods, for example "crash".
    kind: str
    # Namespace and name, as in "web/shop-1".
    name: str
    detail: str = ""
    since: dt.datetime | None = None
    restarts: int = 0


class Claim(_Model):
    """A claim for a volume that has none."""

    name: str
    lost: bool = False
    since: dt.datetime | None = None


class App(_Model):
    """Something under GitOps that is not as it should be."""

    # "ArgoCD" or "Flux".
    tool: str
    kind: str
    name: str
    # "failed", "differs", "paused" or "unknown".
    state: str
    detail: str = ""


class Certificate(_Model):
    name: str
    not_after: dt.datetime | None = None
    # When cert-manager replaces it.
    renewal_at: dt.datetime | None = None
    problem: str = ""


class Image(_Model):
    """An image that runs in the cluster, once for each architecture."""

    # As written in the pod, for example "nginx:1.27".
    name: str
    # Repository and digest, for example "docker.io/library/nginx@sha256:…". With several
    # architectures this is the digest of the list, so the platform belongs to it.
    digest: str = ""
    # For example "linux/arm64".
    platform: str = ""
    # Namespace and name of the applications that use it, for example "web/shop".
    apps: list[str] = Field(default_factory=list)
    # Applications beyond those listed.
    more: int = 0
    # Why it cannot be examined, for example "local". Empty if it can.
    problem: str = ""


class Place(_Model):
    """Where an application comes from: a path in a Git repository, or a chart."""

    # "git", "helm" or "oci". Only Git repositories have merge requests.
    kind: str = ""
    repo: str = ""
    path: str = ""
    # Branch, tag or version, as written in ArgoCD or Flux.
    revision: str = ""
    chart: str = ""


class Owner(_Model):
    """Who manages an application."""

    # "ArgoCD", "Flux", "Helm", "k3s", "unclear", or empty for nobody.
    tool: str = ""
    # For example "Application" or "HelmRelease".
    kind: str = ""
    # Namespace and name of the application of ArgoCD, of the object of Flux or of the release.
    name: str = ""
    # For Helm: chart and version, as in "podinfo-6.7.0".
    chart: str = ""
    sources: list[Place] = Field(default_factory=list)
    # Where the object of ArgoCD or Flux is defined itself, for example by an app of apps.
    defined_in: Owner | None = None
    # Why it is unclear.
    doubt: Text | None = None


class MergeRequest(_Model):
    """An open merge request, for example of Renovate, in a repository that an app comes from."""

    repo: str
    iid: int
    title: str
    url: str = ""
    author: str = ""
    branch: str = ""
    # The files it changes.
    files: list[str] = Field(default_factory=list)
    # The applications it concerns, by namespace and name.
    apps: list[str] = Field(default_factory=list)
    # The changed lines, to find the images it is about. Only the first few kilobytes.
    changes: str = ""


class ClusterSnapshot(_Model):
    # "unreachable" as in the answers of servers, because the database looks at it.
    probe_mode: str = "full"
    error_kind: str = ""
    error: Text | None = None

    # The cluster that was asked.
    id: str = ""
    server: str = ""
    version: str = ""
    # A provider that has its own support dates, for example "EKS".
    provider: str = ""
    # What makes the answers less reliable.
    doubts: list[Text] = Field(default_factory=list)
    # Why something could not be read, by the name of the rule that needs it.
    missing: dict[str, list[Text]] = Field(default_factory=dict)

    nodes: list[Node] = Field(default_factory=list)
    workloads: int = 0
    short: list[Workload] = Field(default_factory=list)
    pods: int = 0
    pod_problems: list[PodProblem] = Field(default_factory=list)
    claims: int = 0
    open_claims: list[Claim] = Field(default_factory=list)
    # The tools for GitOps that are installed.
    tools: list[str] = Field(default_factory=list)
    apps: int = 0
    app_problems: list[App] = Field(default_factory=list)
    certificates: list[Certificate] = Field(default_factory=list)
    # None if the pods could not be read.
    images: list[Image] | None = None
    # Who manages each application, by namespace and name. None if not known.
    owners: dict[str, Owner] | None = None
    merge_requests: list[MergeRequest] = Field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.probe_mode != "unreachable"


Owner.model_rebuild()
