# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import shutil

import pytest
from hlidskjalf_core import secrets
from hlidskjalf_core.errors import SecretsUnavailable, StorageError, WorkspaceError
from hlidskjalf_core.registry import Registry


class MemoryStore:
    def __init__(self):
        self.values = {}

    def get(self, workspace_id, name):
        return self.values.get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self.values[workspace_id, name] = value

    def delete(self, workspace_id, name):
        self.values.pop((workspace_id, name), None)

    def names(self, workspace_id):
        return {name for owner, name in self.values if owner == workspace_id}


class BrokenStore(MemoryStore):
    def names(self, workspace_id):
        raise SecretsUnavailable("The desktop keyring is locked.")


def fill(registry, workspace):
    with registry.database(workspace) as db:
        db.add_snapshot("a", "health", dt.datetime.now(dt.UTC), 1)


def test_remembers_workspaces(registry, workspace, tmp_path):
    again = Registry(tmp_path / "data")
    assert [entry.workspace for entry in again.entries()] == [workspace]


def test_delete_removes_data_and_secrets_of_this_workspace_only(registry, workspace, tmp_path):
    other = registry.create(tmp_path / "other", "Other", production=False)
    store = MemoryStore()
    for each in (workspace, other):
        fill(registry, each)
        store.set(each.id, "sudo", "x")
    assert registry.delete(workspace, store) is None
    assert list(store.values) == [(other.id, "sudo")]
    assert [p.name for p in (tmp_path / "data" / "workspaces").iterdir()] == [other.id]
    assert [entry.workspace for entry in registry.entries()] == [other]
    assert (workspace.root / "workspace.yaml").exists()


def test_delete_reports_an_unreachable_keyring(registry, workspace, tmp_path):
    fill(registry, workspace)
    assert "locked" in str(registry.delete(workspace, BrokenStore()))
    assert registry.entries() == []
    assert list((tmp_path / "data" / "workspaces").iterdir()) == []


def test_a_moved_folder_keeps_its_data(registry, workspace, tmp_path):
    fill(registry, workspace)
    workspace.root.rename(tmp_path / "moved")
    assert registry.entries()[0].problem is not None
    moved = registry.open(tmp_path / "moved")
    assert [entry.root for entry in registry.entries()] == [tmp_path / "moved"]
    with registry.database(moved) as db:
        assert db.latest_snapshot("a", "health")


def test_a_copy_must_not_share_data(registry, workspace, tmp_path):
    shutil.copytree(workspace.root, tmp_path / "copy")
    with pytest.raises(WorkspaceError, match="copy of"):
        registry.open(tmp_path / "copy")


def test_a_damaged_list_is_not_overwritten(registry, workspace, tmp_path):
    file = tmp_path / "data" / "workspaces.json"
    file.write_text("{")
    with pytest.raises(StorageError):
        registry.open(workspace.root)
    assert file.read_text() == "{"


def test_missing_secrets(registry, workspace):
    file = workspace.root / "workspace.yaml"
    file.write_text(file.read_text() + "secrets: [sudo, registry]\n")
    workspace = registry.open(workspace.root)
    store = MemoryStore()
    store.set(workspace.id, "sudo", "x")
    assert secrets.missing(workspace, store) == ["registry"]
