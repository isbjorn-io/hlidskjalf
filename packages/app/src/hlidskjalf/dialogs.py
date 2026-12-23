# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from hlidskjalf_core.change.models import Plan, Preflight
from hlidskjalf_core.credentials import (
    GITLAB,
    KINDS,
    LLM,
    REGISTRY,
    entry_name,
    gitlab_entry,
    gitlab_value,
    login_value,
    registry_entry,
)
from hlidskjalf_core.inventory import Host, ImportResult
from hlidskjalf_core.rating.thresholds import Limit, Thresholds
from hlidskjalf_core.workspace import LlmSettings, Workspace
from pydantic import ValidationError
from PySide6.QtCore import QLocale, Qt, Signal
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.changer import Request
from hlidskjalf.i18n import say, tr
from hlidskjalf.states import check_title, effect, plan_notes, plan_title, result_word

PRODUCTION_COLOR = "#b3261e"
PRODUCTION_STYLE = (
    f"background: {PRODUCTION_COLOR}; color: white; font-weight: bold; padding: 4px 10px;"
)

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


class KeyField(QWidget):
    """Where the private key for SSH lies. Only the place is kept, never the key."""

    def __init__(self) -> None:
        super().__init__()
        self.path = QLineEdit()
        self.path.setPlaceholderText(tr("from the SSH configuration or the agent"))
        self.choose = QPushButton(tr("Choose…"))
        self.choose.clicked.connect(self._choose)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.path, 1)
        row.addWidget(self.choose)

    def _choose(self) -> None:
        start = Path.home() / ".ssh"
        found, _ = QFileDialog.getOpenFileName(
            self, tr("Choose private SSH key"), str(start if start.is_dir() else Path.home())
        )
        if found:
            self.set_path(Path(found))

    def set_path(self, path: Path) -> None:
        """Below the home folder as ~/…, so the inventory also fits other users."""
        try:
            self.path.setText(f"~/{path.relative_to(Path.home()).as_posix()}")
        except ValueError:
            self.path.setText(str(path))

    def text(self) -> str:
        return self.path.text().strip()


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
        self.key = KeyField()
        form.addRow(tr("SSH key:"), self.key)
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
            key=self.key.text(),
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
        for kind in (*KINDS, REGISTRY, GITLAB, LLM):
            self.kind.addItem(_kind_text(kind), kind)
        self.scope = QComboBox()
        self.scope.addItem(tr("All servers"), {})
        for group in sorted({group for host in hosts for group in host.groups}):
            self.scope.addItem(tr("Group {name}", name=group), {"group": group})
        for host in hosts:
            self.scope.addItem(tr("Server {name}", name=host.name), {"host": host.name})
        # Only for registries.
        self.registry = QLineEdit()
        self.registry.setPlaceholderText(tr("for example ghcr.io or registry.example.com:5000"))
        self.username = QLineEdit()
        # Only for GitLab, if the API is not at the host of the repository URLs.
        self.address = QLineEdit()
        self.address.setPlaceholderText(tr("empty: https:// and the server above"))
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.save = QPushButton(tr("Save"))
        self.save.clicked.connect(self._save)

        self.body.addWidget(
            plain_label(
                tr(
                    "Passwords are stored in the keyring of this computer. The workspace folder "
                    "only contains the names of the entries. SSH keys need no entry here. "
                    "A registry login is used to examine private images, also those in clusters. "
                    "Logins in the cluster itself are never read. A GitLab token is used to read "
                    "open merge requests for applications in clusters and to open new ones. "
                    "Reading needs the scope read_api, opening merge requests the scope api. "
                    "An LLM token is only needed if the LLM asks for one."
                )
            )
        )
        self.body.addWidget(self.list)
        self.body.addWidget(self.remove)
        form = self.form = QFormLayout()
        form.addRow(tr("Type:"), self.kind)
        form.addRow(tr("Applies to:"), self.scope)
        form.addRow(tr("Registry:"), self.registry)
        form.addRow(tr("User name:"), self.username)
        form.addRow(tr("API address:"), self.address)
        form.addRow(tr("Password:"), self.password)
        self.body.addLayout(form)
        self.body.addWidget(self.save)
        self.buttons.setStandardButtons(_Button.Close)
        self.body.addWidget(self.buttons)
        for button in (self.remove, self.save):
            button.setAutoDefault(False)
        for field in (self.password, self.registry, self.username, self.address):
            field.textChanged.connect(self._update_buttons)
        self.password.returnPressed.connect(self._save)
        self.kind.currentIndexChanged.connect(self._kind_changed)
        self._kind_changed()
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

    def _registry_chosen(self) -> bool:
        return self.kind.currentData() == REGISTRY

    def _gitlab_chosen(self) -> bool:
        return self.kind.currentData() == GITLAB

    def _llm_chosen(self) -> bool:
        return self.kind.currentData() == LLM

    def _kind_changed(self) -> None:
        registry, gitlab, llm = self._registry_chosen(), self._gitlab_chosen(), self._llm_chosen()
        self.form.setRowVisible(self.scope, not (registry or gitlab or llm))
        self.form.setRowVisible(self.registry, registry or gitlab)
        self.form.setRowVisible(self.username, registry)
        self.form.setRowVisible(self.address, gitlab)
        self.form.labelForField(self.registry).setText(tr("Server:") if gitlab else tr("Registry:"))
        token = gitlab or llm
        self.form.labelForField(self.password).setText(tr("Token:") if token else tr("Password:"))
        if gitlab:
            self.registry.setPlaceholderText(tr("as in the URLs of the repositories"))
        else:
            self.registry.setPlaceholderText(tr("for example ghcr.io or registry.example.com:5000"))
        self._update_buttons()

    def _ready(self) -> bool:
        if self._registry_chosen() or self._gitlab_chosen():
            server = self.registry.text().strip()
            usable = bool(server) and "/" not in server and " " not in server
            if self._gitlab_chosen():
                address = self.address.text().strip()
                fits = not address or address.startswith(("https://", "http://"))
                return usable and fits and bool(self.password.text())
            return usable and bool(self.username.text().strip() and self.password.text())
        return bool(self.password.text())

    def _save(self) -> None:
        if not self._ready():
            return
        if self._registry_chosen():
            name = registry_entry(self.registry.text().strip())
            value = login_value(self.username.text().strip(), self.password.text())
        elif self._gitlab_chosen():
            name = gitlab_entry(self.registry.text().strip())
            value = gitlab_value(self.password.text(), self.address.text().strip())
        elif self._llm_chosen():
            name, value = LLM, self.password.text()
        else:
            name = entry_name(self.kind.currentData(), **self.scope.currentData())
            value = self.password.text()
        self.save_requested.emit(name, value)
        self.password.clear()

    def _update_buttons(self) -> None:
        self.remove.setEnabled(self.list.currentItem() is not None)
        self.save.setEnabled(self._ready())


def _kind_text(kind: str) -> str:
    texts = {
        "ssh": tr("SSH password"),
        "sudo": tr("sudo password"),
        REGISTRY: tr("Registry login"),
        GITLAB: tr("GitLab token"),
        LLM: tr("LLM token"),
    }
    return texts.get(kind, kind)


def _entry_text(name: str) -> str:
    if name == LLM:
        return _kind_text(LLM)
    kind, _, scope = name.partition(":")
    if kind in (REGISTRY, GITLAB) and scope:
        return f"{_kind_text(kind)}: {scope}"
    what, _, target = scope.partition(":")
    if kind not in KINDS:
        return name  # written by hand, or for a later version
    if what == "group":
        return f"{_kind_text(kind)}: {tr('Group {name}', name=target)}"
    if what == "host":
        return f"{_kind_text(kind)}: {tr('Server {name}', name=target)}"
    return f"{_kind_text(kind)}: {tr('All servers')}"


class SettingsDialog(_Dialog):
    """Everything in workspace.yaml that is meant to be changed by hand."""

    test_requested = Signal(object)

    def __init__(self, workspace: Workspace, parent: QWidget | None = None) -> None:
        super().__init__(tr("Settings"), parent)
        config = workspace.config
        self.name = QLineEdit(config.name)
        self.production = QCheckBox(tr("Production environment"))
        self.production.setChecked(config.production)
        self.interval, self.retention = QSpinBox(), QSpinBox()
        self.interval.setRange(1, 1440)
        self.interval.setValue(config.interval_minutes)
        self.interval.setSuffix(" " + tr("minutes"))
        self.retention.setRange(1, 36500)
        self.retention.setValue(config.retention_days)
        self.retention.setSuffix(" " + tr("days"))
        form = QFormLayout()
        form.addRow(tr("Name:"), self.name)
        form.addRow("", self.production)
        form.addRow(tr("Query every:"), self.interval)
        form.addRow(tr("Keep measurements for:"), self.retention)
        self.body.addLayout(form)

        llm = config.llm
        self.llm_enabled = QCheckBox(tr("Use an LLM"))
        self.llm_enabled.setChecked(llm.enabled)
        self.llm_url, self.llm_model = QLineEdit(llm.url), QLineEdit(llm.model)
        self.llm_url.setPlaceholderText("http://localhost:11434/v1")
        self.llm_model.setPlaceholderText("qwen3:4b")
        self.llm_timeout = QSpinBox()
        self.llm_timeout.setRange(5, 600)
        self.llm_timeout.setValue(llm.timeout_seconds)
        self.llm_timeout.setSuffix(" " + tr("seconds"))
        self.llm_test = QPushButton(tr("Test connection"))
        self.llm_test.setAutoDefault(False)
        self.llm_test.clicked.connect(lambda: self.test_requested.emit(self.llm_settings()))
        self.llm_result = plain_label("")
        about = plain_label(
            tr(
                "The LLM explains vulnerabilities, classifies failed updates and drafts report "
                "texts. It decides nothing and changes nothing. Any service with an "
                "OpenAI-compatible API can be used, local, self-hosted or in the cloud. With a "
                "cloud service the requests leave your network, with names and versions of "
                "your servers. Passwords and tokens are taken out of every request. Plain http "
                "only goes to this computer or a private network. A token, if needed, is "
                "entered under Credentials."
            )
        )
        llm_form = QFormLayout()
        llm_form.addRow("", self.llm_enabled)
        llm_form.addRow(tr("Address:"), self.llm_url)
        llm_form.addRow(tr("Model:"), self.llm_model)
        llm_form.addRow(tr("Wait at most:"), self.llm_timeout)
        test_row = QHBoxLayout()
        test_row.addWidget(self.llm_test)
        test_row.addWidget(self.llm_result, 1)
        llm_form.addRow("", test_row)
        title = plain_label(tr("LLM"))
        font = title.font()
        font.setBold(True)
        title.setFont(font)
        self.body.addWidget(title)
        self.body.addWidget(about)
        self.body.addLayout(llm_form)

        self.limits: dict[str, tuple[QLineEdit, QLineEdit]] = {}
        self.ages: dict[str, QLineEdit] = {}
        grid = QGridLayout()
        for column, text in enumerate((tr("Threshold"), tr("yellow"), tr("red"))):
            grid.addWidget(plain_label(text), 0, column)
        for row, (key, title) in enumerate(threshold_titles().items(), start=1):
            value = getattr(config.thresholds, key)
            grid.addWidget(plain_label(title), row, 0)
            if isinstance(value, Limit):
                fields = (_number_field(value.yellow), _number_field(value.red))
                self.limits[key] = fields
                grid.addWidget(fields[0], row, 1)
                grid.addWidget(fields[1], row, 2)
            else:
                self.ages[key] = _number_field(value)
                grid.addWidget(self.ages[key], row, 1)
        grid.setColumnStretch(0, 1)
        inner = QWidget()
        inner.setLayout(grid)
        area = QScrollArea()
        area.setWidget(inner)
        area.setWidgetResizable(True)
        bar = area.verticalScrollBar().sizeHint().width()
        area.setMinimumSize(inner.sizeHint().width() + bar + 2 * area.frameWidth(), 320)
        self.body.addWidget(area, 1)
        self.body.addWidget(plain_label(tr("An empty field switches the threshold off.")))
        self.problem = plain_label("")
        self.body.addWidget(self.problem)
        defaults = self.buttons.addButton(_Button.RestoreDefaults)
        defaults.clicked.connect(self._restore)
        self.body.addWidget(self.buttons)
        for field in self.findChildren(QLineEdit):
            field.textChanged.connect(self._validate)
        self.llm_enabled.toggled.connect(self._validate)
        self._validate()

    def _restore(self) -> None:
        """Only the thresholds. The rest has no sensible default."""
        defaults = Thresholds()
        for key, fields in self.limits.items():
            limit = getattr(defaults, key)
            for field, value in zip(fields, (limit.yellow, limit.red), strict=True):
                field.setText(_number_text(value))
        for key, field in self.ages.items():
            field.setText(_number_text(getattr(defaults, key)))

    def thresholds(self) -> Thresholds:
        """Raises ValueError if a field makes no sense."""
        values: dict[str, Any] = {
            key: {"yellow": _number(yellow), "red": _number(red)}
            for key, (yellow, red) in self.limits.items()
        }
        return Thresholds(**values, **{key: _number(field) for key, field in self.ages.items()})

    def settings(self) -> dict[str, Any]:
        return {
            "name": self.name.text().strip(),
            "production": self.production.isChecked(),
            "interval_minutes": self.interval.value(),
            "retention_days": self.retention.value(),
            "thresholds": self.thresholds(),
            "llm": self.llm_settings(),
        }

    def llm_settings(self) -> LlmSettings:
        return LlmSettings(
            enabled=self.llm_enabled.isChecked(),
            url=self.llm_url.text().strip(),
            model=self.llm_model.text().strip(),
            timeout_seconds=self.llm_timeout.value(),
        )

    def show_test(self, text: str, ok: bool) -> None:
        self.llm_result.setText(text)
        self.llm_result.setStyleSheet("" if ok else "color: #a40000;")
        self.llm_test.setEnabled(True)

    def _validate(self) -> None:
        problem = ""
        try:
            self.thresholds()
        except ValidationError as exc:
            titles = threshold_titles()
            wrong = [titles.get(str(error["loc"][0]), "?") for error in exc.errors()]
            problem = tr("Please check: {names}", names=", ".join(dict.fromkeys(wrong)))
        except ValueError:
            problem = tr("Please enter numbers only.")
        url = self.llm_url.text().strip()
        if url and not url.startswith(("http://", "https://")):
            problem = tr("The address of the LLM must start with http:// or https://.")
        elif self.llm_enabled.isChecked() and not (url and self.llm_model.text().strip()):
            problem = tr("The LLM needs an address and a model.")
        self.problem.setText(problem)
        self.ok.setEnabled(not problem and bool(self.name.text().strip()))


def threshold_titles() -> dict[str, str]:
    return {
        "disk_percent": tr("Disk space in use, in percent"),
        "memory_percent": tr("Memory in use, in percent"),
        "load_per_cpu": tr("Load per processor"),
        "failed_services": tr("Failed services"),
        "reboot_days": tr("Pending reboot, days since the last start"),
        "support_days": tr("Days until the end of support, below"),
        "backup_hours": tr("Age of the backup in hours"),
        "certificate_days": tr("Days until a certificate expires, below"),
        "container_restarts": tr("Restarts of a container"),
        "update_days": tr("Pending security updates, days since the last update"),
        "exploited_cves": tr("Exploited CVEs"),
        "critical_cves_fixable": tr("Critical CVEs with an available fix"),
        "critical_cves_unfixed": tr("Critical CVEs without an update"),
        "high_cves_fixable": tr("High CVEs with an available fix"),
        "data_hours": tr("Measurements are outdated after hours"),
        "package_data_hours": tr("Package data is outdated after hours"),
        "cve_data_days": tr("Vulnerability data is outdated after days"),
    }


def _number_field(value: float | None) -> QLineEdit:
    field = QLineEdit(_number_text(value))
    field.setMaximumWidth(90)
    return field


def _number_text(value: float | None) -> str:
    return "" if value is None else QLocale().toString(float(value), "g", 6)


def _number(field: QLineEdit) -> float | None:
    if not (text := field.text().strip()):
        return None
    value, valid = QLocale().toDouble(text)
    if not valid:
        raise ValueError(text)
    return value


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


class PlanDialog(_Dialog):
    """What should be planned, and for which servers. Nothing is changed by it."""

    def __init__(
        self,
        hosts: list[str],
        chosen: Collection[str],
        *,
        packages: Mapping[str, Collection[str]] | None = None,
        blocks: Mapping[str, Mapping[str, Collection[str]]] | None = None,
        unblocks: Mapping[str, Collection[str]] | None = None,
        cve: str = "",
        unfixed: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        """`packages` are those of the vulnerability `cve`, for each server.

        `blocks` holds the servers and their vulnerabilities for each module that can be
        blocked, `unblocks` the servers for each own block. `unfixed`: there is no update.
        """
        super().__init__(tr("Plan change"), parent)
        self._packages = packages or {}
        self._options: list[tuple[QRadioButton, dict[str, Any], set[str]]] = []
        every = set(hosts)
        self.names = QLineEdit()
        self.names.setPlaceholderText(tr("package names, separated by commas"))
        self.removals = QCheckBox(tr("Allow the removal of packages if an update needs it"))
        self.removals.setToolTip(tr("Every removal still has to be confirmed separately."))
        if cve:
            self.body.addWidget(plain_label(cve))
        self._add(tr("Security updates"), {"scope": "security"}, every)
        self._add(tr("All updates"), {"scope": "all"}, every)
        if self._packages:
            text = tr("Only the packages of this vulnerability")
            self._add(text, {"scope": "packages", "names": self._packages}, set(self._packages))
        self.own = self._add(tr("Only these packages:"), {"scope": "packages"}, every)
        self.body.addWidget(self.names)
        self.body.addWidget(self.removals)
        for module, found in (blocks or {}).items():
            cves = ", ".join(sorted({cve for listed in found.values() for cve in listed}))
            button = self._add(
                tr(
                    "Block the kernel module {name} until there is a fix ({cves})",
                    name=module,
                    cves=cves,
                ),
                {"action": "block", "module": module},
                set(found),
            )
            if unfixed and cve in cves:
                button.setChecked(True)
        for module, names in (unblocks or {}).items():
            self._add(
                tr("Remove the block of the kernel module {name}", name=module),
                {"action": "unblock", "module": module},
                set(names),
            )
        self.list = QListWidget()
        for name in hosts:
            item = QListWidgetItem(name, self.list)
            on = name in chosen
            item.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
        self.body.addWidget(plain_label(tr("Servers:")))
        self.body.addWidget(self.list, 1)
        self.body.addWidget(
            plain_label(
                tr(
                    "For updates, the servers fetch the current package data. "
                    "Apart from that, planning changes nothing on them."
                )
            )
        )
        self.ok.setText(tr("Create plan"))
        self.body.addWidget(self.buttons)
        if not any(button.isChecked() for button, _, _ in self._options):
            self._options[0][0].setChecked(True)
        for button, _, _ in self._options:
            button.toggled.connect(self._validate)
        self.names.textEdited.connect(lambda _: self.own.setChecked(True))
        self.names.textChanged.connect(self._validate)
        self.list.itemChanged.connect(self._validate)
        self._validate()

    def _add(self, text: str, values: dict[str, Any], hosts: set[str]) -> QRadioButton:
        button = QRadioButton(text)
        self._options.append((button, values, hosts))
        self.body.addWidget(button)
        return button

    def _current(self) -> tuple[QRadioButton, dict[str, Any], set[str]]:
        return next(option for option in self._options if option[0].isChecked())

    def _validate(self) -> None:
        button, values, possible = self._current()
        self.list.blockSignals(True)
        for row in range(self.list.count()):
            item = self.list.item(row)
            flags = Qt.ItemFlag.ItemIsUserCheckable
            if item.text() in possible:
                flags |= Qt.ItemFlag.ItemIsEnabled
            item.setFlags(flags)
        self.list.blockSignals(False)
        self.removals.setEnabled("action" not in values)
        named = button is not self.own or bool(self._names())
        self.ok.setEnabled(bool(self.hosts()) and named)

    def _names(self) -> list[str]:
        return [name for name in re.split(r"[,\s]+", self.names.text()) if name]

    def hosts(self) -> list[str]:
        """The ticked servers for which the choice makes sense."""
        items = (self.list.item(row) for row in range(self.list.count()))
        return [
            item.text()
            for item in items
            if item.flags() & Qt.ItemFlag.ItemIsEnabled
            and item.checkState() == Qt.CheckState.Checked
        ]

    def request(self) -> Request:
        button, values, _ = self._current()
        if button is self.own:
            values = values | {"names": {host: self._names() for host in self.hosts()}}
        removals = self.removals.isChecked() and "action" not in values
        return Request(**values, removals=removals)


class ApprovalDialog(_Dialog):
    """The decision. Everything that speaks against it is in here."""

    def __init__(
        self,
        workspace: Workspace,
        plans: list[Plan],
        preflights: Mapping[str, Preflight],
        reboots: Collection[str],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(tr("Approve change"), parent)
        self.setMinimumWidth(720)
        name = workspace.config.name
        self._production = workspace.config.production
        self._name = name
        self.boxes: dict[str, dict[str, QCheckBox]] = {}
        self.confirmation = QLineEdit()
        if self._production:
            marker = QLabel(tr("PRODUCTION"))
            marker.setStyleSheet(PRODUCTION_STYLE)
            self.body.addWidget(marker)
        self.body.addWidget(
            plain_label(tr("Workspace {name}. The servers are changed in this order:", name=name))
        )
        inner = QWidget()
        listed = QVBoxLayout(inner)
        for number, plan in enumerate(plans, start=1):
            title = plain_label(f"{number}. {plan.host}")
            title.setStyleSheet("font-weight: bold;")
            listed.addWidget(title)
            listed.addWidget(
                plain_label("\n".join(_summary(plan, preflights[plan.host], plan.host in reboots)))
            )
            for change in plan.removed:
                box = QCheckBox(
                    tr(
                        "Remove {package} {version} from {host}",
                        package=change.name,
                        version=change.old,
                        host=plan.host,
                    )
                )
                box.toggled.connect(self._validate)
                self.boxes.setdefault(plan.host, {})[change.name] = box
                listed.addWidget(box)
        listed.addStretch()
        area = QScrollArea()
        area.setWidget(inner)
        area.setWidgetResizable(True)
        area.setMinimumHeight(280)
        self.body.addWidget(area, 1)
        self.body.addWidget(
            plain_label(
                tr(
                    "Please make sure that there is a current backup or snapshot of each server. "
                    "Hlidskjalf cannot undo an update."
                )
            )
        )
        if self._production:
            text = tr("Type the name “{name}” to confirm:", name=name)
            self.body.addWidget(plain_label(text))
            self.body.addWidget(self.confirmation)
        self.ok.setText(tr("Approve and carry out"))
        # Enter must not be enough for this.
        self.ok.setAutoDefault(False)
        self.ok.setDefault(False)
        self.buttons.button(_Button.Cancel).setDefault(True)
        self.body.addWidget(self.buttons)
        self.confirmation.textChanged.connect(self._validate)
        self._validate()

    def removals(self) -> dict[str, list[str]]:
        return {
            host: [name for name, box in boxes.items() if box.isChecked()]
            for host, boxes in self.boxes.items()
        }

    def typed_name(self) -> str:
        return self.confirmation.text().strip()

    def _validate(self) -> None:
        ticked = all(box.isChecked() for boxes in self.boxes.values() for box in boxes.values())
        self.ok.setEnabled(ticked and (not self._production or self.typed_name() == self._name))


def _summary(plan: Plan, checked: Preflight, reboot: bool) -> list[str]:
    lines = [plan_title(plan), effect(plan)]
    if reboot:
        lines.append(tr("The server is restarted afterwards."))
    else:
        lines.append(tr("The server is not restarted."))
    lines += plan_notes(plan, reboot=reboot)[1:]
    lines += [
        f"{check_title(c.name)} ({result_word(c.result)}): {say(c.text)}" for c in checked.open
    ]
    return lines
