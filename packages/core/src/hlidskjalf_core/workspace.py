# SPDX-License-Identifier: Apache-2.0
"""A workspace: one folder per environment, made of plain text files."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, ValidationError

from hlidskjalf_core.errors import WorkspaceError
from hlidskjalf_core.files import YamlFile, write_atomic
from hlidskjalf_core.rating.thresholds import Thresholds

WORKSPACE_FILE = "workspace.yaml"
INVENTORY_DIR = "inventory"
HOSTS_FILE = "hosts.yaml"

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class WorkspaceConfig(BaseModel):
    """Contents of workspace.yaml.

    Unknown keys are errors: a mistyped `production` must not silently turn a
    production environment into a test environment.
    """

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    id: uuid.UUID
    name: Name
    production: StrictBool
    interval_minutes: int = Field(default=15, ge=1, le=1440)
    retention_days: int = Field(default=365, ge=1)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    # Names of keyring entries this workspace expects. Never the values.
    secrets: list[Name] = Field(default_factory=list)


@dataclass(frozen=True)
class Workspace:
    root: Path
    config: WorkspaceConfig

    @property
    def id(self) -> str:
        return str(self.config.id)

    @property
    def inventory_dir(self) -> Path:
        return self.root / INVENTORY_DIR

    @property
    def hosts_file(self) -> Path:
        return self.inventory_dir / HOSTS_FILE


def create(root: Path, name: str, *, production: bool) -> Workspace:
    """Create a workspace in a new or empty folder. A fresh Git repository counts as empty."""
    if not name.strip():
        raise WorkspaceError("The workspace needs a name.")
    root = root.expanduser().absolute()
    try:
        root.mkdir(parents=True, exist_ok=True)
        if any(entry.name != ".git" for entry in root.iterdir()):
            raise WorkspaceError("{path} is not empty.", path=root)
        (root / INVENTORY_DIR).mkdir()
        write_atomic(root / INVENTORY_DIR / HOSTS_FILE, "all:\n  hosts: {}\n")
        write_atomic(
            root / WORKSPACE_FILE,
            f"version: 1\nid: {uuid.uuid4()}\nname: ''\nproduction: {str(production).lower()}\n",
        )
    except OSError as exc:
        raise WorkspaceError(
            "{path} cannot be written: {reason}", path=root, reason=exc.strerror
        ) from exc
    # Through the YAML library, so that names with special characters are quoted.
    file = YamlFile(root / WORKSPACE_FILE)
    file.data["name"] = name.strip()
    file.save()
    return load(root)


def load(root: Path) -> Workspace:
    root = root.expanduser().absolute()
    path = root / WORKSPACE_FILE
    if not path.is_file():
        raise WorkspaceError("{path} is not a workspace: workspace.yaml is missing.", path=root)
    data = YamlFile(path).data
    if not isinstance(data, dict):
        raise WorkspaceError("{path} must contain key-value pairs.", path=path)
    version = data.get("version")
    if isinstance(version, int) and version > 1:
        raise WorkspaceError("{path} was written by a newer version of Hlidskjalf.", path=path)
    try:
        config = WorkspaceConfig.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        )
        raise WorkspaceError("{path} is invalid: {reason}", path=path, reason=details) from exc
    return Workspace(root=root, config=config)
