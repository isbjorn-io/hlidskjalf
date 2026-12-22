# SPDX-License-Identifier: Apache-2.0
"""clusters.yaml: the clusters of a workspace. It holds a path and never credentials."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError, model_validator

from hlidskjalf_core.cluster import kubeconfig
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.errors import ClusterError, StorageError
from hlidskjalf_core.files import YamlFile, write_atomic
from hlidskjalf_core.workspace import Name, Workspace, _invalid

CLUSTERS_FILE = "clusters.yaml"


class Cluster(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: Name
    # "~" is the folder of the user. Relative paths start at the folder of the workspace.
    kubeconfig: Name
    context: Name
    # The id of the namespace kube-system. It never changes, so a kubeconfig that
    # leads to another cluster one day is noticed.
    id: Name
    # Helm keeps its releases in secrets, so reading them has to be allowed.
    helm: StrictBool = False


class Clusters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    clusters: list[Cluster] = Field(default_factory=list)

    @model_validator(mode="after")
    def _names_differ(self) -> Clusters:
        names = [cluster.name for cluster in self.clusters]
        if len(names) != len(set(names)):
            raise ValueError("two clusters have the same name")
        return self


def load(workspace: Workspace) -> list[Cluster]:
    path = workspace.root / CLUSTERS_FILE
    if not path.exists():
        return []
    return _parsed(YamlFile(path))


def add(workspace: Workspace, cluster: Cluster) -> None:
    if any(known.name == cluster.name for known in load(workspace)):
        raise ClusterError("{name} is already in the list.", name=cluster.name)
    path = workspace.root / CLUSTERS_FILE
    if not path.exists():
        write_atomic(path, "version: 1\nclusters: []\n")
    file = YamlFile(path)
    if not file.data.get("clusters"):
        file.data["clusters"] = []
    file.data["clusters"].append(cluster.model_dump(exclude_defaults=True))
    _parsed(file)
    file.save()


def remove(workspace: Workspace, name: str) -> None:
    """Take a cluster off the list. The cluster itself is not touched."""
    if all(known.name != name for known in load(workspace)):
        raise ClusterError("{name} is not in the list.", name=name)
    file = YamlFile(workspace.root / CLUSTERS_FILE)
    entries = file.data["clusters"]
    del entries[next(i for i, entry in enumerate(entries) if entry["name"] == name)]
    file.save()


def allow_helm(workspace: Workspace, name: str, allowed: bool) -> None:
    """Whether the app may use helm for this cluster, which reads the secrets of releases."""
    if all(known.name != name for known in load(workspace)):
        raise ClusterError("{name} is not in the list.", name=name)
    file = YamlFile(workspace.root / CLUSTERS_FILE)
    entry = next(entry for entry in file.data["clusters"] if entry["name"] == name)
    if allowed:
        entry["helm"] = True
    else:
        entry.pop("helm", None)
    _parsed(file)
    file.save()


def path_of(workspace: Workspace, text: str) -> Path:
    return workspace.root / Path(text).expanduser()


def _parsed(file: YamlFile) -> list[Cluster]:
    try:
        return Clusters.model_validate(file.data).clusters
    except ValidationError as exc:
        raise _invalid(file.path, exc) from exc


class Trust:
    """The login programs that the user has agreed to on this computer.

    Not part of the workspace: whoever hands on a workspace must not be able to
    agree for somebody else.
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def allows(self, context: Context) -> bool:
        return not context.command or context.fingerprint in self._read()

    def add(self, context: Context) -> None:
        if not context.command:
            return
        known = sorted({*self._read(), context.fingerprint})
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            write_atomic(self._path, json.dumps(known, indent=2) + "\n", mode=0o600)
        except OSError as exc:
            raise StorageError(
                "{path} cannot be written: {reason}", path=self._path, reason=exc
            ) from exc

    def _read(self) -> set[str]:
        try:
            return set(json.loads(self._path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return set()  # asks again


def context_of(workspace: Workspace, cluster: Cluster) -> Context:
    return kubeconfig.context(path_of(workspace, cluster.kubeconfig), cluster.context)
