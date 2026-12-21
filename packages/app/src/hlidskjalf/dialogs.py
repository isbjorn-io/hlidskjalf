# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import re
from pathlib import Path

from hlidskjalf_core.credentials import KINDS, entry_name
from hlidskjalf_core.inventory import Host, ImportResult
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.i18n import tr

_Button = QDialogButtonBox.StandardButton


def plain_label(text: str) -> QLabel:
    """A label that never interprets names from files as HTML."""
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


class _Dialog(QDialog):
    def __init__(self, title: str, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(480)
        self.body = QVBoxLayout(self)
        self.buttons = QDialogButtonBox(_Button.Ok | _Button.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)

    def showEvent(self, event: QShowEvent) -> None:
        # Qt ignores wrapped text when it picks the height, and would cut it off.
        self.setMinimumHeight(self.body.totalHeightForWidth(self.width()))
        super().showEvent(event)

    @property
    def ok(self) -> QPushButton:
        return self.buttons.button(_Button.Ok)


class NewWorkspaceDialog(_Dialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(tr("New workspace"), parent)
        self.name = QLineEdit()
        self.folder = QLineEdit()
        self.production = QCheckBox(tr("Production environment"))
        choose = QPushButton(tr("Choose…"))
        choose.clicked.connect(self._choose)
        row = QHBoxLayout()
        row.addWidget(self.folder)
        row.addWidget(choose)
        form = QFormLayout()
        form.addRow(tr("Name:"), self.name)
        form.addRow(tr("Folder:"), row)
        form.addRow("", plain_label(tr("The folder must be new or empty.")))
        form.addRow("", self.production)
        self.body.addLayout(form)
        self.body.addWidget(self.buttons)
        for field in (self.name, self.folder):
            field.textChanged.connect(self._validate)
        self._validate()

    def _choose(self) -> None:
        if path := QFileDialog.getExistingDirectory(self, tr("Choose folder")):
            self.folder.setText(path)

    def _validate(self) -> None:
        self.ok.setEnabled(bool(self.name.text().strip() and self.folder.text().strip()))

    def path(self) -> Path:
        return Path(self.folder.text().strip()).expanduser()


class AddHostDialog(_Dialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(tr("Add server"), parent)
        self.name, self.address, self.user, self.groups = (QLineEdit() for _ in range(4))
        self.groups.setPlaceholderText(tr("separated by commas"))
        self.port = QSpinBox()
        self.port.setRange(0, 65535)
        self.port.setSpecialValueText(tr("Default"))  # shown for 0
        form = QFormLayout()
        form.addRow(tr("Name:"), self.name)
        form.addRow(tr("Address:"), self.address)
        form.addRow(tr("User:"), self.user)
        form.addRow(tr("Port:"), self.port)
        form.addRow(tr("Groups:"), self.groups)
        self.body.addLayout(form)
        self.body.addWidget(
            plain_label(tr("Fields left empty are taken from the SSH configuration."))
        )
        self.body.addWidget(self.buttons)
        self.name.textChanged.connect(lambda text: self.ok.setEnabled(bool(text.strip())))
        self.ok.setEnabled(False)

    def host(self) -> Host:
        return Host(
            name=self.name.text().strip(),
            address=self.address.text().strip(),
            user=self.user.text().strip(),
            port=self.port.value() or None,
            groups=tuple(g for g in re.split(r"[,\s]+", self.groups.text()) if g),
        )


class SshImportDialog(_Dialog):
    def __init__(
        self, aliases: list[str], present: set[str], parent: QWidget | None = None
    ) -> None:
        super().__init__(tr("Import from SSH configuration"), parent)
        self.list = QListWidget()
        for alias in aliases:
            item = QListWidgetItem(alias, self.list)
            if alias in present:
                item.setFlags(Qt.ItemFlag.NoItemFlags)
                item.setCheckState(Qt.CheckState.Checked)
            else:
                item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Unchecked)
        self.body.addWidget(self.list)
        self.body.addWidget(self.buttons)
        self.list.itemChanged.connect(self._validate)
        self._validate()

    def _validate(self) -> None:
        self.ok.setEnabled(bool(self.selected()))

    def selected(self) -> list[str]:
        items = (self.list.item(row) for row in range(self.list.count()))
        return [
            item.text()
            for item in items
            if item.flags() & Qt.ItemFlag.ItemIsEnabled
            and item.checkState() == Qt.CheckState.Checked
        ]


class CredentialsDialog(_Dialog):
    """Passwords of a workspace. They are only ever entered here, never shown."""

    save_requested = Signal(str, str)
    remove_requested = Signal(str)

    def __init__(self, hosts: list[Host], parent: QWidget | None = None) -> None:
        super().__init__(tr("Credentials"), parent)
        self.list = QListWidget()
        self.remove = QPushButton(tr("Remove"))
        self.remove.clicked.connect(
            lambda: self.remove_requested.emit(
                self.list.currentItem().data(Qt.ItemDataRole.UserRole)
            )
        )
        self.kind = QComboBox()
        for kind in KINDS:
            self.kind.addItem(_kind_text(kind), kind)
        self.scope = QComboBox()
        self.scope.addItem(tr("All servers"), {})
        for group in sorted({group for host in hosts for group in host.groups}):
            self.scope.addItem(tr("Group {name}", name=group), {"group": group})
        for host in hosts:
            self.scope.addItem(tr("Server {name}", name=host.name), {"host": host.name})
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.save = QPushButton(tr("Save"))
        self.save.clicked.connect(self._save)

        self.body.addWidget(
            plain_label(
                tr(
                    "Passwords are stored in the keyring of this computer. The workspace folder "
                    "only contains the names of the entries. SSH keys need no entry here."
                )
            )
        )
        self.body.addWidget(self.list)
        self.body.addWidget(self.remove)
        form = QFormLayout()
        form.addRow(tr("Type:"), self.kind)
        form.addRow(tr("Applies to:"), self.scope)
        form.addRow(tr("Password:"), self.password)
        self.body.addLayout(form)
        self.body.addWidget(self.save)
        self.buttons.setStandardButtons(_Button.Close)
        self.body.addWidget(self.buttons)
        for button in (self.remove, self.save):
            button.setAutoDefault(False)
        self.password.textChanged.connect(self._update_buttons)
        self.password.returnPressed.connect(self._save)
        self.list.currentItemChanged.connect(self._update_buttons)
        self._update_buttons()

    def show_entries(self, names: list[str], absent: list[str]) -> None:
        self.list.clear()
        for name in names:
            text = _entry_text(name)
            if name in absent:
                text += f" – {tr('missing on this computer')}"
            QListWidgetItem(text, self.list).setData(Qt.ItemDataRole.UserRole, name)
        self._update_buttons()

    def _save(self) -> None:
        if self.password.text():
            name = entry_name(self.kind.currentData(), **self.scope.currentData())
            self.save_requested.emit(name, self.password.text())
            self.password.clear()

    def _update_buttons(self) -> None:
        self.remove.setEnabled(self.list.currentItem() is not None)
        self.save.setEnabled(bool(self.password.text()))


def _kind_text(kind: str) -> str:
    return {"ssh": tr("SSH password"), "sudo": tr("sudo password")}.get(kind, kind)


def _entry_text(name: str) -> str:
    kind, _, scope = name.partition(":")
    what, _, target = scope.partition(":")
    if kind not in KINDS:
        return name  # written by hand, or for a later version
    if what == "group":
        return f"{_kind_text(kind)}: {tr('Group {name}', name=target)}"
    if what == "host":
        return f"{_kind_text(kind)}: {tr('Server {name}', name=target)}"
    return f"{_kind_text(kind)}: {tr('All servers')}"


class DeleteWorkspaceDialog(_Dialog):
    def __init__(self, workspace: Workspace, parent: QWidget | None = None) -> None:
        super().__init__(tr("Delete workspace"), parent)
        name = workspace.config.name
        self.confirmation = QLineEdit()
        self.trash_folder = QCheckBox(tr("Also move this folder to the trash:"))
        self.body.addWidget(
            plain_label(
                tr(
                    "This deletes the measurements, logs and keyring entries of this workspace "
                    "on this computer. It cannot be undone."
                )
            )
        )
        self.body.addWidget(self.trash_folder)
        self.body.addWidget(plain_label(str(workspace.root)))
        self.body.addWidget(plain_label(tr("Type the name “{name}” to confirm:", name=name)))
        self.body.addWidget(self.confirmation)
        self.body.addWidget(self.buttons)
        self.ok.setText(tr("Delete"))
        self.ok.setEnabled(False)
        self.confirmation.textChanged.connect(lambda text: self.ok.setEnabled(text.strip() == name))


def import_summary(result: ImportResult) -> tuple[str, str]:
    """Short text and details for the message shown after an import."""
    text = [tr("Added: {count}", count=len(result.added))]
    if result.already_present:
        text.append(tr("Already present: {names}", names=", ".join(result.already_present)))
    details = []
    for title, entries in (
        (tr("Left out because they contain credentials:"), result.secrets_left_out),
        (tr("Existing group variables were kept:"), result.kept_group_vars),
    ):
        if entries:
            details.append("\n".join([title, *(f"  {entry}" for entry in entries)]))
    return "\n".join(text), "\n\n".join(details)
