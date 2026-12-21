# SPDX-License-Identifier: Apache-2.0
"""The workspaces known on this computer, and their local data."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path

from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.errors import SecretsUnavailable, StorageError, WorkspaceError
from hlidskjalf_core.files import write_atomic
from hlidskjalf_core.paths import data_dir
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace


@dataclass(frozen=True)
class Entry:
    """A known workspace. Without `workspace` its folder is gone or broken, see `problem`."""

    root: Path
    workspace: Workspace | None
    problem: WorkspaceError | None = None


class Registry:
    def __init__(self, base: Path | None = None) -> None:
        self._base = base or data_dir()
        self._file = self._base / "workspaces.json"

    def entries(self) -> list[Entry]:
        result = []
        for path in self._read().values():
            try:
                result.append(Entry(path, workspaces.load(path)))
            except WorkspaceError as exc:
                result.append(Entry(path, None, exc))
        return result

    def create(self, root: Path, name: str, *, production: bool) -> Workspace:
        workspace = workspaces.create(root, name, production=production)
        self._remember(workspace)
        return workspace

    def open(self, root: Path) -> Workspace:
        workspace = workspaces.load(root)
        self._remember(workspace)
        return workspace

    def forget(self, root: Path) -> None:
        """Take a folder off the list. Its local data stays, in case it comes back."""
        self._write({key: path for key, path in self._read().items() if path != root})

    def database(self, workspace: Workspace) -> Database:
        return Database(self._data(workspace) / "data.sqlite")

    @property
    def cache(self) -> Path:
        """Downloads that are the same for every workspace."""
        return self._base / "cache"

    def files(self, workspace: Workspace) -> Path:
        """Larger files of one workspace. They are deleted together with it."""
        return self._data(workspace) / "files"

    def trust(self, workspace: Workspace) -> Trust:
        """The login programs of clusters that the user has agreed to."""
        return Trust(self._data(workspace) / "programs.json")

    def delete(self, workspace: Workspace, store: SecretStore) -> SecretsUnavailable | None:
        """Delete local data and credentials. The folder itself is not touched.

        If the keyring cannot be reached, everything else is still deleted and
        the problem is returned, because entries may then be left in it.
        """
        problem = None
        try:
            for name in store.names(workspace.id):
                store.delete(workspace.id, name)
        except SecretsUnavailable as exc:
            problem = exc
        data = self._data(workspace)
        try:
            if data.exists():
                shutil.rmtree(data)
        except OSError as exc:
            raise StorageError(
                "The local data in {path} cannot be deleted: {reason}", path=data, reason=exc
            ) from exc
        self._write({key: path for key, path in self._read().items() if key != workspace.id})
        return problem

    def _data(self, workspace: Workspace) -> Path:
        return self._base / "workspaces" / workspace.id

    def _remember(self, workspace: Workspace) -> None:
        """Data and credentials hang on the id, so two folders must never share one."""
        known = self._read()
        other = known.get(workspace.id)
        if other and other != workspace.root and _has_id(other, workspace.id):
            raise WorkspaceError(
                "{path} is a copy of {other}. Give it a new “id” in workspace.yaml first.",
                path=workspace.root,
                other=other,
            )
        known = {key: path for key, path in known.items() if path != workspace.root}
        self._write(known | {workspace.id: workspace.root})

    def _read(self) -> dict[str, Path]:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
            return {str(key): Path(path) for key, path in data.items()}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            raise StorageError(
                "The list of workspaces in {path} cannot be read: {reason}",
                path=self._file,
                reason=exc,
            ) from exc

    def _write(self, known: dict[str, Path]) -> None:
        try:
            self._base.mkdir(parents=True, exist_ok=True, mode=0o700)
            text = json.dumps({key: str(path) for key, path in known.items()}, indent=2)
            write_atomic(self._file, text + "\n", mode=0o600)
        except OSError as exc:
            raise StorageError(
                "The list of workspaces in {path} cannot be written: {reason}",
                path=self._file,
                reason=exc,
            ) from exc


def _has_id(root: Path, workspace_id: str) -> bool:
    try:
        return workspaces.load(root).id == workspace_id
    except WorkspaceError:
        return False
