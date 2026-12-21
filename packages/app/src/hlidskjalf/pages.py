# SPDX-License-Identifier: GPL-3.0-only
"""The two pages of the main window: all workspaces, and one opened workspace."""

from __future__ import annotations

from pathlib import Path

from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.rating.thresholds import Level, Thresholds
from hlidskjalf_core.registry import Entry
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QDateTime, QLocale, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.dialogs import plain_label
from hlidskjalf.i18n import explain, tr
from hlidskjalf.states import describe, describe_rating, describe_report

PRODUCTION_STYLE = "background: #b3261e; color: white; font-weight: bold; padding: 4px 10px;"
WARNING_STYLE = "background: #fff3cd; color: #4d3800; padding: 6px 10px;"


class StartPage(QWidget):
    create_requested = Signal()
    choose_requested = Signal()
    open_requested = Signal(Path)
    forget_requested = Signal(Path)

    def __init__(self) -> None:
        super().__init__()
        self.empty = plain_label(tr("No workspace yet. Create one, or open an existing folder."))
        self.list = QListWidget()
        self.list.itemActivated.connect(lambda _: self._emit(self.open_requested))
        self.list.currentItemChanged.connect(self._update_buttons)
        create = QPushButton(tr("New…"))
        create.clicked.connect(self.create_requested)
        choose = QPushButton(tr("Open folder…"))
        choose.clicked.connect(self.choose_requested)
        self.open_button = QPushButton(tr("Open"))
        self.open_button.clicked.connect(lambda: self._emit(self.open_requested))
        self.forget_button = QPushButton(tr("Remove from list"))
        self.forget_button.clicked.connect(lambda: self._emit(self.forget_requested))

        title = QLabel(tr("Workspaces"))
        title.setStyleSheet("font-size: 18pt;")
        buttons = QHBoxLayout()
        for button in (create, choose):
            buttons.addWidget(button)
        buttons.addStretch()
        for button in (self.forget_button, self.open_button):
            buttons.addWidget(button)
        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addWidget(self.empty)
        layout.addWidget(self.list)
        layout.addLayout(buttons)

    def show_entries(self, entries: list[Entry]) -> None:
        self.list.clear()
        for entry in entries:
            if entry.workspace:
                title = entry.workspace.config.name
                if entry.workspace.config.production:
                    title += f"  [{tr('PRODUCTION')}]"
                detail = str(entry.root)
            else:
                title = entry.root.name
                detail = tr("not usable: {reason}", reason=explain(entry.problem))
            item = QListWidgetItem(f"{title}\n{detail}", self.list)
            item.setData(Qt.ItemDataRole.UserRole, entry)
        self.empty.setVisible(not entries)
        self.list.setVisible(bool(entries))
        self._update_buttons()

    def _entry(self) -> Entry | None:
        item = self.list.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _emit(self, signal: Signal) -> None:
        if entry := self._entry():
            signal.emit(entry.root)

    def _update_buttons(self) -> None:
        entry = self._entry()
        self.open_button.setEnabled(bool(entry))
        # A working workspace is deleted from its own page, including its data.
        self.forget_button.setEnabled(bool(entry and not entry.workspace))


def _light(level: Level) -> QIcon:
    """A coloured dot. The text next to it says the same for those who cannot tell the colours."""
    colors = {Level.RED: "#c62828", Level.YELLOW: "#f9a825", Level.GREEN: "#2e7d32"}
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor(colors.get(level, "#9e9e9e")))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(3, 3, 26, 26)
    painter.end()
    return QIcon(pixmap)


class WorkspacePage(QWidget):
    back_requested = Signal()
    add_requested = Signal()
    ssh_import_requested = Signal()
    file_import_requested = Signal()
    folder_import_requested = Signal()
    remove_requested = Signal(str)
    delete_requested = Signal()
    refresh_requested = Signal()
    cancel_requested = Signal()
    check_requested = Signal()
    credentials_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.hosts: list[Host] = []
        self.states: dict[str, State] = {}
        self.reports: dict[str, Report] = {}
        self.thresholds = Thresholds()
        self.name = plain_label("")
        self.name.setStyleSheet("font-size: 18pt;")
        self.production = QLabel(tr("PRODUCTION"))
        self.production.setStyleSheet(PRODUCTION_STYLE)
        self.path = plain_label("")
        self.problem = plain_label("")
        self.problem.setStyleSheet(WARNING_STYLE)
        self.refresh_problem = plain_label("")
        self.refresh_problem.setStyleSheet(WARNING_STYLE)
        self.status = plain_label("")

        back = QPushButton(tr("All workspaces"))
        back.clicked.connect(self.back_requested)
        self.add = QPushButton(tr("Add server…"))
        self.add.clicked.connect(self.add_requested)
        self.imports = QPushButton(tr("Import"))
        menu = QMenu(self.imports)
        menu.addAction(tr("From SSH configuration…"), self.ssh_import_requested.emit)
        menu.addAction(tr("Ansible inventory file…"), self.file_import_requested.emit)
        menu.addAction(tr("Ansible inventory folder…"), self.folder_import_requested.emit)
        self.imports.setMenu(menu)
        self.remove = QPushButton(tr("Remove server"))
        self.remove.clicked.connect(lambda: self.remove_requested.emit(self.selected()))
        self.refresh = QPushButton(tr("Query now"))
        self.refresh.clicked.connect(self.refresh_requested)
        self.check = QPushButton(tr("Check CVEs"))
        self.check.setToolTip(
            tr(
                "Compares the last known packages and images with current vulnerability data. "
                "The first time this downloads about 2 GB. Images are examined on this computer."
            )
        )
        self.check.clicked.connect(self.check_requested)
        self.cancel = QPushButton(tr("Stop"))
        self.cancel.clicked.connect(self.cancel_requested)
        self.credentials = QPushButton(tr("Credentials…"))
        self.credentials.clicked.connect(self.credentials_requested)
        self.delete = QPushButton(tr("Delete workspace…"))
        self.delete.clicked.connect(self.delete_requested)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(
            [
                tr("Server"),
                tr("Rating"),
                tr("State"),
                tr("CVEs"),
                tr("Queried"),
                tr("Address"),
                tr("User"),
                tr("Port"),
                tr("Groups"),
            ]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        # Otherwise long cells are cut off, and with them what was not checked.
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self._busy = False
        self._collecting = False

        head = QHBoxLayout()
        head.addWidget(self.name, 1)
        head.addWidget(self.production)
        head.addWidget(back)
        tools = QHBoxLayout()
        for button in (
            self.refresh,
            self.check,
            self.cancel,
            self.add,
            self.imports,
            self.remove,
            self.credentials,
        ):
            tools.addWidget(button)
        tools.addStretch()
        tools.addWidget(self.delete)
        layout = QVBoxLayout(self)
        layout.addLayout(head)
        layout.addWidget(self.path)
        layout.addWidget(self.problem)
        layout.addWidget(self.refresh_problem)
        layout.addLayout(tools)
        layout.addWidget(self.table)
        layout.addWidget(self.status)

    def show_workspace(self, workspace: Workspace) -> None:
        self.name.setText(workspace.config.name)
        self.path.setText(str(workspace.root))
        self.production.setVisible(workspace.config.production)
        self.thresholds = workspace.config.thresholds
        self.show_ratings()

    def clear(self) -> None:
        self.states = {}
        self.reports = {}
        self.show_hosts([])
        self.show_refresh_problem("")

    def show_hosts(self, hosts: list[Host]) -> None:
        selected = self.selected()
        self.hosts = hosts
        self.show_problem("")
        self.table.setRowCount(len(hosts))
        for row, host in enumerate(hosts):
            port = str(host.port) if host.port else ""
            texts = (
                host.name,
                "",
                "",
                "",
                "",
                host.address,
                host.user,
                port,
                ", ".join(host.groups),
            )
            for column, text in enumerate(texts):
                self.table.setItem(row, column, QTableWidgetItem(text))
            self._fill_state(row)
        self.table.clearSelection()
        for row, host in enumerate(hosts):
            if host.name == selected:
                self.table.selectRow(row)
        self._update_buttons()
        self._update_status()

    def show_problem(self, text: str) -> None:
        self.problem.setText(text)
        self.problem.setVisible(bool(text))

    def show_refresh_problem(self, text: str) -> None:
        self.refresh_problem.setText(text)
        self.refresh_problem.setVisible(bool(text))

    def show_older(self, states: dict[str, State], reports: dict[str, Report]) -> None:
        """Results from the database. A running query may already have newer ones."""
        self.states = states | self.states
        self.reports = reports | self.reports
        self.show_ratings()

    def show_ratings(self) -> None:
        """Also needed without new data, because old data does not stay green."""
        for row in range(len(self.hosts)):
            self._fill_state(row)

    def show_state(self, state: State) -> None:
        self.states[state.host] = state
        for row, host in enumerate(self.hosts):
            if host.name == state.host:
                self._fill_state(row)

    def show_report(self, name: str, report: Report) -> None:
        self.reports[name] = report
        for row, host in enumerate(self.hosts):
            if host.name == name:
                self._fill_state(row)

    def _fill_state(self, row: int) -> None:
        state = self.states.get(self.hosts[row].name)
        report = self.reports.get(self.hosts[row].name)
        level, *rating = describe_rating(state, report, self.thresholds)
        self.table.item(row, 1).setIcon(_light(level))
        for column, (text, details) in enumerate(
            (rating, describe(state), describe_report(report)), start=1
        ):
            self.table.item(row, column).setText(text)
            self.table.item(row, column).setToolTip(details)
        if state:
            moment = QDateTime.fromSecsSinceEpoch(int(state.collected_at.timestamp()))
            shown = QLocale().toString(moment, QLocale.FormatType.ShortFormat)
            self.table.item(row, 4).setText(shown)

    def set_collecting(self, collecting: bool) -> None:
        self._collecting = collecting
        self._update_buttons()
        self._update_status()

    def set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._update_buttons()
        self._update_status()

    def selected(self) -> str:
        rows = self.table.selectionModel().selectedRows()
        return self.table.item(rows[0].row(), 0).text() if rows else ""

    def _update_buttons(self) -> None:
        self.refresh.setEnabled(not self._collecting and bool(self.hosts))
        self.check.setEnabled(not self._collecting and bool(self.hosts))
        self.cancel.setEnabled(self._collecting)
        for button in (self.add, self.imports, self.credentials, self.delete):
            button.setEnabled(not self._busy)
        self.remove.setEnabled(not self._busy and bool(self.selected()))

    def _update_status(self) -> None:
        if self._busy:
            text = tr("Reading inventory…")
        else:
            text = tr("Servers: {count}", count=len(self.hosts))
        if self._collecting:
            text += "  " + tr("Working in the background…")
        self.status.setText(text)
