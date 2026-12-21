# SPDX-License-Identifier: Apache-2.0
import pytest
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.errors import WorkspaceError


@pytest.mark.parametrize("name", ["Kunde X", "a: b # c", "'quoted\"", "yes", "42", "Größe – Ü"])
def test_names_survive_a_round_trip(tmp_path, name):
    created = workspaces.create(tmp_path / "ws", name, production=True)
    assert workspaces.load(tmp_path / "ws") == created
    assert created.config.name == name
    assert created.config.production is True


def test_refuses_a_folder_with_content(tmp_path):
    (tmp_path / "notes.txt").write_text("x")
    with pytest.raises(WorkspaceError, match="not empty"):
        workspaces.create(tmp_path, "x", production=False)
    assert [p.name for p in tmp_path.iterdir()] == ["notes.txt"]


def test_accepts_a_fresh_git_repository(tmp_path):
    (tmp_path / ".git").mkdir()
    workspaces.create(tmp_path, "x", production=False)


VALID = "version: 1\nid: 3b0e8f0e-6f1c-4c39-9f3a-0a3f3a1f5a11\nname: x\nproduction: true\n"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (VALID.replace("production", "prodution"), "prodution"),
        (VALID.replace("true", "'yes'"), "production"),
        (VALID.replace("version: 1", "version: 2"), "newer version"),
        (VALID.replace("3b0e8f0e", "../../etc"), "id"),
        (VALID.replace("name: x", "name: '  '"), "name"),
        ("- a\n", "key-value"),
        ("a: [", "not valid YAML"),
        ("", "key-value"),
    ],
)
def test_broken_files_are_explained(tmp_path, text, message):
    (tmp_path / "workspace.yaml").write_text(text)
    with pytest.raises(WorkspaceError, match=message):
        workspaces.load(tmp_path)


def test_a_folder_without_workspace_file(tmp_path):
    with pytest.raises(WorkspaceError, match="not a workspace"):
        workspaces.load(tmp_path)
