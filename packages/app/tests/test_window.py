# SPDX-License-Identifier: GPL-3.0-only
"""The window with the real core and the real ansible-inventory, only the keyring is replaced."""

import time
from pathlib import Path

import pytest
from helpers import until
from hlidskjalf.dialogs import AddHostDialog, DeleteWorkspaceDialog, SshImportDialog
from hlidskjalf.window import MainWindow
from hlidskjalf_core.errors import SecretsUnavailable
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.registry import Registry
from PySide6.QtWidgets import QMessageBox


class Store:
    def __init__(self):
        self.asked, self.broken = [], False

    def names(self, workspace_id):
        self.asked.append(workspace_id)
        if self.broken:
            raise SecretsUnavailable("The desktop keyring is locked.")
        return set()


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    messages = []
    window = MainWindow(Registry(tmp_path / "data"), Store())
    monkeypatch.setattr(
        window,
        "show_message",
        lambda title, text, details="", icon=None: messages.append((text, details)),
    )
    window.messages = messages
    yield window
    window.close()


def names(window):
    table = window.page.table
    return [table.item(row, 0).text() for row in range(table.rowCount())]


@pytest.fixture
def opened(app, window, tmp_path):
    window.create_workspace(tmp_path / "ws", "Beispiel", production=True)
    until(app, lambda: not window.background.busy)
    return window


def test_create_shows_the_workspace(opened):
    assert opened.pages.currentWidget() is opened.page
    assert "Beispiel" in opened.windowTitle() and "PRODUCTION" in opened.windowTitle()
    assert not opened.page.production.isHidden()
    assert opened.messages == []
    opened.close_workspace()
    assert opened.start.list.count() == 1
    assert "PRODUCTION" in opened.start.list.item(0).text()


def test_the_window_stays_responsive_while_ansible_runs(app, opened):
    opened.add_host(Host("web1", address="10.0.0.1", groups=("web",)))
    longest, last = 0.0, time.monotonic()
    while names(opened) != ["web1"]:
        app.processEvents()
        now = time.monotonic()
        longest, last = max(longest, now - last), now
        time.sleep(0.001)
    assert longest < 0.25
    assert opened.page.table.item(0, 5).text() == "10.0.0.1"
    opened.remove_host("web1")
    until(app, lambda: names(opened) == [])


def test_errors_are_shown(app, opened):
    opened.add_host(Host("web1"))
    opened.add_host(Host("web1"))
    until(app, lambda: opened.messages)
    assert "already exists" in opened.messages[0][0]


def test_changes_made_by_hand_are_picked_up(app, opened):
    hosts = opened.workspace.hosts_file
    hosts.write_text("all:\n  hosts:\n    hand1:\n")
    until(app, lambda: names(opened) == ["hand1"])
    until(app, lambda: not opened.background.busy)

    hosts.write_text("all:\n  hosts: [\n")
    until(app, lambda: not opened.page.problem.isHidden())
    assert names(opened) == ["hand1"], "the last known state stays visible"

    # The way editors save: write a new file, then rename it.
    replacement = hosts.with_name("neu.tmp")
    replacement.write_text("all:\n  hosts:\n    hand2:\n")
    replacement.replace(hosts)
    until(app, lambda: names(opened) == ["hand2"])
    assert opened.page.problem.isHidden()


def test_production_can_be_switched_by_hand(app, opened):
    file = opened.workspace.root / "workspace.yaml"
    file.write_text(file.read_text().replace("production: true", "production: false"))
    until(app, lambda: opened.page.production.isHidden())
    assert "PRODUCTION" not in opened.windowTitle()


def test_results_of_a_closed_workspace_are_dropped(app, opened, tmp_path):
    (opened.workspace.hosts_file).write_text("all:\n  hosts:\n    alt:\n")
    opened.reload()
    opened.create_workspace(tmp_path / "second", "Second", production=False)
    until(app, lambda: not opened.background.busy)
    assert names(opened) == []


def test_import_reports_left_out_credentials(app, opened, tmp_path):
    source = tmp_path / "hosts.ini"
    source.write_text("web1 ansible_password=GEHEIM\n")
    opened.import_inventory(source)
    until(app, lambda: opened.messages and names(opened) == ["web1"])
    text, details = opened.messages[0]
    assert text == "Added: 1"
    assert "web1: ansible_password" in details and "GEHEIM" not in details


@pytest.mark.parametrize("trash", [False, True])
def test_delete(app, opened, tmp_path, trash):
    root, workspace_id = opened.workspace.root, opened.workspace.id
    assert (tmp_path / "data" / "workspaces" / workspace_id).exists()
    opened.delete_workspace(trash_folder=trash)
    until(app, lambda: opened.workspace is None)
    assert opened.secrets.asked == [workspace_id]
    assert not (tmp_path / "data" / "workspaces" / workspace_id).exists()
    assert opened.start.list.count() == 0
    assert root.exists() is not trash
    if trash:
        assert (tmp_path / "xdg" / "Trash" / "files" / "ws" / "workspace.yaml").exists()
    assert opened.messages == []


def test_delete_mentions_an_unreachable_keyring(app, opened):
    opened.secrets.broken = True
    opened.delete_workspace(trash_folder=False)
    until(app, lambda: opened.messages)
    assert "keyring" in opened.messages[0][0]


def test_delete_mentions_a_folder_that_could_not_be_trashed(app, opened, tmp_path):
    (tmp_path / "xdg").rmdir()  # Qt has nowhere to put the trash
    root = opened.workspace.root
    opened.delete_workspace(trash_folder=True)
    until(app, lambda: opened.messages)
    assert str(root) in opened.messages[0][0] and root.exists()


def test_delete_needs_the_exact_name(opened):
    dialog = DeleteWorkspaceDialog(opened.workspace)
    assert not dialog.ok.isEnabled() and not dialog.trash_folder.isChecked()
    dialog.confirmation.setText("beispiel")
    assert not dialog.ok.isEnabled()
    dialog.confirmation.setText("Beispiel")
    assert dialog.ok.isEnabled()


def test_add_dialog(app):
    dialog = AddHostDialog()
    assert not dialog.ok.isEnabled()
    dialog.name.setText(" web1 ")
    dialog.groups.setText("web, prod")
    assert dialog.ok.isEnabled()
    assert dialog.host() == Host("web1", groups=("web", "prod"))
    dialog.key.set_path(Path.home() / ".ssh" / "id_web")
    assert dialog.host().key == "~/.ssh/id_web"
    dialog.key.set_path(Path("/srv/keys/web"))
    assert dialog.host().key == "/srv/keys/web"


def test_a_wrong_key_is_named_and_nothing_added(app, opened, tmp_path):
    opened.add_host(Host("web1", key=str(tmp_path / "missing")))
    until(app, lambda: opened.messages)
    assert "no key" in opened.messages[0][0] and names(opened) == []


def test_ssh_dialog_only_offers_new_servers(app):
    dialog = SshImportDialog(["a", "b"], {"a"})
    assert dialog.selected() == [] and not dialog.ok.isEnabled()
    dialog.list.item(1).setCheckState(dialog.list.item(0).checkState())
    assert dialog.selected() == ["b"] and dialog.ok.isEnabled()


def test_messages_show_names_as_text(app, tmp_path):
    window = MainWindow(Registry(tmp_path / "data"), Store())
    window.show_message("t", "<b>x</b>", "d")
    box = window.findChild(QMessageBox)
    assert box.textFormat().name == "PlainText"
    box.close()
    window.close()
