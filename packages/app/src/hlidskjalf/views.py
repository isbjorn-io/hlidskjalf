# SPDX-License-Identifier: GPL-3.0-only
"""The parts of an open workspace: details of a server, vulnerabilities, unchecked things."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterable
from typing import Any

from hlidskjalf_core.cluster.merge_requests import for_image
from hlidskjalf_core.cluster.models import MergeRequest
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import SEVERITIES, Finding
from hlidskjalf_core.cve.overview import Entry
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.rating.rules import Rating
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.unchecked import Unchecked
from PySide6.QtCore import QAbstractTableModel, QLocale, QModelIndex, Qt, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.dialogs import plain_label
from hlidskjalf.i18n import say, tr
from hlidskjalf.states import area_title, level_word, moment, reason_text, remedy, severity_word


def light(level: Level) -> QIcon:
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


def table(*titles: str) -> QTableWidget:
    """A read-only table whose rows are as high as their text."""
    widget = QTableWidget(0, len(titles))
    _set_up(widget, titles)
    return widget


def _set_up(widget: QTableWidget, titles: Iterable[str]) -> None:
    widget.setHorizontalHeaderLabels(list(titles))
    widget.verticalHeader().hide()
    # Otherwise long cells are cut off, and with them what was not checked.
    widget.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)


def fill(widget: QTableWidget, rows: Iterable[Iterable[str]]) -> None:
    rows = [list(row) for row in rows]
    widget.setRowCount(len(rows))
    for number, row in enumerate(rows):
        for column, text in enumerate(row):
            widget.setItem(number, column, QTableWidgetItem(text))


class RatingTable(QTableWidget):
    """The result of every rule, the worst first."""

    def __init__(self) -> None:
        super().__init__(0, 3)
        _set_up(self, (tr("Area"), tr("Rating"), tr("Reason")))
        header = self.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

    def show_ratings(self, ratings: list[Rating]) -> None:
        order = list(Level)
        ratings = sorted(ratings, key=lambda rating: order.index(rating.level))
        fill(
            self,
            (
                (
                    area_title(rating.rule),
                    level_word(rating.level),
                    "\n".join(reason_text(reason) for reason in rating.reasons),
                )
                for rating in ratings
            ),
        )
        for row, rating in enumerate(ratings):
            self.item(row, 1).setIcon(light(rating.level))


def facts_table() -> QTableWidget:
    widget = table(tr("Property"), tr("Value"))
    header = widget.horizontalHeader()
    header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    return widget


class ServerDetails(QWidget):
    terminal_requested = Signal(str)
    exposed_changed = Signal(str, bool)

    def __init__(self) -> None:
        super().__init__()
        self.host: Host | None = None
        self.title = plain_label("")
        self.title.setStyleSheet("font-size: 13pt;")
        self.exposed = QCheckBox(tr("Reachable from the internet"))
        self.exposed.setToolTip(
            tr("Vulnerabilities of such servers are listed first among equally severe ones.")
        )
        self.exposed.clicked.connect(lambda on: self.exposed_changed.emit(self.host.name, on))
        self.terminal = QPushButton(tr("Open terminal"))
        self.terminal.clicked.connect(lambda: self.terminal_requested.emit(self.host.name))
        self.ratings = RatingTable()
        self.facts = facts_table()

        head = QHBoxLayout()
        head.addWidget(self.title, 1)
        head.addWidget(self.exposed)
        head.addWidget(self.terminal)
        parts = QSplitter()
        parts.addWidget(self.ratings)
        parts.addWidget(self.facts)
        parts.setStretchFactor(0, 3)
        parts.setStretchFactor(1, 2)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(head)
        layout.addWidget(parts, 1)

    def show_server(
        self, host: Host | None, state: State | None, ratings: list[Rating], node: str = ""
    ) -> None:
        self.host = host
        for button in (self.exposed, self.terminal):
            button.setEnabled(host is not None)
        self.title.setText(host.name if host else tr("Select a server to see its details."))
        self.exposed.setChecked(bool(host and host.exposed))
        self.ratings.show_ratings(ratings if host else [])
        fill(self.facts, _facts(host, state, node) if host else ())


def _facts(host: Host, state: State | None, node: str = "") -> Iterable[tuple[str, str]]:
    yield tr("Address"), host.address
    yield tr("User"), host.user
    yield tr("Port"), str(host.port or "")
    yield tr("Groups"), ", ".join(host.groups)
    if node:
        # Updates of the server then drain the node first.
        yield tr("Node"), node
    if state is None or not state.snapshot.reachable:
        return
    s = state.snapshot
    yield tr("Operating system"), s.display_os
    yield tr("Kernel"), s.identity.kernel.release
    if s.identity.booted_at:
        yield tr("Last start"), moment(s.identity.booted_at)
    yield tr("Virtualization"), s.identity.virtualization.type
    if s.memory.usable:
        size = QLocale().formattedDataSize(s.memory.total_kb * 1024)
        yield tr("Processors and memory"), f"{s.load.cpu_count} / {size}"
    for disk in s.filesystems.items.items:
        size = QLocale().formattedDataSize(disk.size_kb * 1024)
        yield tr("File system {mount}", mount=disk.mount), f"{disk.use_percent} % / {size}"
    for entry in s.containers.containers.items:
        health = f", {entry.health}" if entry.health else ""
        yield (
            tr("Container {name}", name=entry.name),
            f"{entry.state}{health}\n{entry.image}",
        )


class UncheckedView(QWidget):
    """What nobody should take for good news. Part of every later report as well."""

    def __init__(self) -> None:
        super().__init__()
        note = plain_label(
            tr(
                "Never checked: software installed without the package manager, libraries built "
                "into programs, and containers of ordinary users (rootless Podman)."
            )
        )
        self.table = table(tr("Server or cluster"), tr("Area"), tr("Reason"))
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        layout = QVBoxLayout(self)
        layout.addWidget(note)
        layout.addWidget(self.table)

    def show_entries(self, entries: list[tuple[str, Unchecked]]) -> None:
        position = self.table.verticalScrollBar().value()
        fill(
            self.table,
            ((host, area_title(entry.area), say(entry.text)) for host, entry in entries),
        )
        self.table.verticalScrollBar().setValue(position)


class _CveModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self.entries: list[Entry] = []
        self.titles = [
            tr("CVE"),
            tr("Severity"),
            tr("Exploited"),
            tr("Likelihood"),
            tr("Package"),
            tr("Remedy"),
            tr("Servers and clusters"),
            tr("Description"),
        ]

    def show(self, entries: list[Entry]) -> None:
        self.beginResetModel()
        self.entries = entries
        self.endResetModel()

    def rowCount(self, parent: QModelIndex | None = None) -> int:
        return 0 if parent and parent.isValid() else len(self.entries)

    def columnCount(self, parent: QModelIndex | None = None) -> int:
        return 0 if parent and parent.isValid() else len(self.titles)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = 0) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.titles[section]
        if role == Qt.ItemDataRole.ToolTipRole and section == 3:
            return tr("Probability of exploitation within 30 days (EPSS)")
        return None

    def data(self, index: QModelIndex, role: int = 0) -> Any:
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        entry = self.entries[index.row()]
        finding = entry.finding
        match index.column():
            case 0:
                return finding.id
            case 1:
                return severity_word(finding.severity)
            case 2:
                return tr("yes") if finding.exploited else ""
            case 3:
                if finding.epss is None:
                    return ""
                return QLocale().toString(finding.epss * 100, "f", 1) + " %"
            case 4:
                return f"{finding.package} ({finding.image})" if finding.image else finding.package
            case 5:
                return remedy(finding)
            case 6:
                hosts = entry.hosts
                return hosts[0] if len(hosts) == 1 else str(len(hosts))
            case _:
                return finding.title


class CveView(QWidget):
    """All vulnerabilities of a workspace in the order in which they should be dealt with."""

    hints_changed = Signal(bool)
    plan_requested = Signal(object)
    # Place and application of an image in a cluster, to update it by merge request.
    merge_requested = Signal(str, str)
    explain_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self._plannable = False
        self._llm = False
        self.all: list[Entry] = []
        # The open merge requests of a cluster, by its label in the list of places.
        self.merge_requests: Callable[[str], list[MergeRequest]] = lambda _: []
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("CVE, package, server or text"))
        self.search.setClearButtonEnabled(True)
        self.severity = QComboBox()
        self.severity.addItem(tr("All severities"), len(SEVERITIES))
        for number, name in enumerate(SEVERITIES[:3]):
            self.severity.addItem(tr("from {severity}", severity=severity_word(name)), number)
        self.server = QComboBox()
        self.fixable = QCheckBox(tr("Remedy available"))
        self.exploited = QCheckBox(tr("Exploited"))
        self.exposed = QCheckBox(tr("Reachable from the internet"))
        self.hints = QCheckBox(tr("Hints from Red Hat"))
        self.hints.setToolTip(
            tr(
                "AlmaLinux and Rocky Linux only list what is fixed already. Red Hat also lists "
                "open vulnerabilities, but both build their own packages."
            )
        )
        self.count = plain_label("")
        self.model = _CveModel()
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setWordWrap(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        for column, width in enumerate((150, 80, 90, 110, 200, 220, 110)):
            needed = self.table.horizontalHeader().sectionSizeHint(column)
            self.table.setColumnWidth(column, max(width, needed))
        self.details = plain_label("")
        self.details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.link = QPushButton(tr("Open description in the browser"))
        self.link.clicked.connect(self._open_link)
        self.explain = QPushButton(tr("Explain with LLM…"))
        self.explain.clicked.connect(lambda: self.explain_requested.emit(self.selected()))
        self.plan = QPushButton(tr("Plan remedy…"))
        self.plan.clicked.connect(self._plan_clicked)
        self.where = table(tr("Server or cluster"), tr("Package"), tr("Installed"), tr("Remedy"))
        self.where.itemSelectionChanged.connect(lambda: self.set_plannable(self._plannable))
        self.where.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        filters = QHBoxLayout()
        filters.addWidget(self.search, 1)
        for widget in (self.severity, self.server, self.fixable, self.exploited, self.exposed):
            filters.addWidget(widget)
        filters.addWidget(self.hints)
        about = QHBoxLayout()
        about.addWidget(self.details, 1)
        about.addWidget(self.link)
        about.addWidget(self.explain)
        about.addWidget(self.plan)
        below = QWidget()
        lower = QVBoxLayout(below)
        lower.setContentsMargins(0, 0, 0, 0)
        lower.addLayout(about)
        lower.addWidget(self.where)
        parts = QSplitter(Qt.Orientation.Vertical)
        parts.addWidget(self.table)
        parts.addWidget(below)
        parts.setStretchFactor(0, 3)
        parts.setStretchFactor(1, 1)
        layout = QVBoxLayout(self)
        layout.addLayout(filters)
        layout.addWidget(self.count)
        layout.addWidget(parts, 1)

        self.search.textChanged.connect(self._filter)
        self.severity.currentIndexChanged.connect(self._filter)
        self.server.currentIndexChanged.connect(self._filter)
        for box in (self.fixable, self.exploited, self.exposed):
            box.toggled.connect(self._filter)
        self.hints.toggled.connect(self.hints_changed)
        self.table.selectionModel().selectionChanged.connect(lambda *_: self._show_details())
        self.show_servers([])
        self._show_details()

    def show_servers(self, names: list[str]) -> None:
        chosen = self.server.currentData()
        self.server.blockSignals(True)
        self.server.clear()
        self.server.addItem(tr("All servers and clusters"), "")
        for name in names:
            self.server.addItem(name, name)
        self.server.setCurrentIndex(max(0, self.server.findData(chosen)))
        self.server.blockSignals(False)

    def show_entries(self, entries: list[Entry]) -> None:
        self.all = entries
        self._filter()

    def selected(self) -> Entry | None:
        rows = self.table.selectionModel().selectedRows()
        return self.model.entries[rows[0].row()] if rows else None

    def _filter(self) -> None:
        words = self.search.text().lower().split()
        severity, server = self.severity.currentData(), self.server.currentData()

        def wanted(entry: Entry) -> bool:
            finding = entry.finding
            if severity < len(SEVERITIES) and SEVERITIES.index(finding.severity) > severity:
                return False
            if self.fixable.isChecked() and not any(
                f.fixed or f.needs_reboot for _, f in entry.where
            ):
                return False
            if self.exploited.isChecked() and not finding.exploited:
                return False
            if self.exposed.isChecked() and not entry.exposed:
                return False
            if server and all(host != server for host, _ in entry.where):
                return False
            if not words:
                return True
            text = " ".join(
                (finding.id, finding.package, finding.image, finding.title, *entry.hosts)
            ).lower()
            return all(word in text for word in words)

        def key(entry: Entry) -> tuple[str, str, str]:
            return (entry.finding.id, entry.finding.package, entry.finding.hint_from)

        chosen = self.selected()
        shown = [entry for entry in self.all if wanted(entry)]
        self.model.show(shown)
        self.count.setText(tr("Shown: {count} of {total}", count=len(shown), total=len(self.all)))
        if chosen:
            for row, entry in enumerate(shown):
                if key(entry) == key(chosen):
                    self.table.selectRow(row)
                    break
        self._show_details()

    def _show_details(self) -> None:
        entry = self.selected()
        self.set_plannable(self._plannable)
        self.explain.setVisible(self._llm)
        self.explain.setEnabled(entry is not None)
        self.link.setVisible(bool(entry and entry.finding.url.startswith("https://")))
        if entry is None:
            self.details.setText(tr("Select a vulnerability to see where it occurs."))
            fill(self.where, ())
            return
        finding = entry.finding
        lines = [f"{finding.id}: {finding.title}" if finding.title else finding.id]
        if finding.hint_from:
            lines.append(tr("Only {source} says so. Please verify it.", source=finding.hint_from))
        self.details.setText("\n".join(lines))
        fill(
            self.where,
            (
                (_place(host, found), _package(found), found.installed, self._remedy(host, found))
                for host, found in entry.where
            ),
        )

    def _remedy(self, host: str, found: Finding) -> str:
        """In a cluster also the open merge requests for the applications that use the image."""
        text = remedy(found)
        if not found.apps:
            return text
        for request in for_image(self.merge_requests(host), found.apps, found.image):
            line = tr("Open merge request !{iid}: {title}", iid=request.iid, title=request.title)
            text = f"{text}\n{line}" if text else line
        return text

    def set_llm(self, on: bool) -> None:
        self._llm = on
        self._show_details()

    def set_plannable(self, on: bool) -> None:
        self._plannable = on
        entry = self.selected()
        # Images are replaced where they are built, not on the server. In a cluster from Git.
        own = bool(entry and any(not found.image for _, found in entry.where))
        self.plan.setEnabled((own and on) or (not own and self._in_cluster() is not None))

    def _in_cluster(self) -> tuple[str, str] | None:
        """The place and application of the chosen row, or of the first in a cluster."""
        entry = self.selected()
        if entry is None:
            return None
        places = [(host, found) for host, found in entry.where if found.apps]
        row = self.where.currentRow() if self.where.selectedItems() else -1
        if 0 <= row < len(entry.where) and entry.where[row][1].apps:
            places = [entry.where[row]]
        return (places[0][0], places[0][1].apps[0]) if places else None

    def _plan_clicked(self) -> None:
        entry = self.selected()
        if entry and any(not found.image for _, found in entry.where):
            self.plan_requested.emit(entry)
        elif found := self._in_cluster():
            self.merge_requested.emit(*found)

    def _open_link(self) -> None:
        if (entry := self.selected()) and entry.finding.url.startswith("https://"):
            QDesktopServices.openUrl(QUrl(entry.finding.url))


def _place(host: str, found: Finding) -> str:
    """In a cluster also the applications that use the image."""
    if not found.apps:
        return host
    more = tr(" and {count} more", count=found.more_apps) if found.more_apps else ""
    return f"{host}: {', '.join(found.apps)}{more}"


def _package(found: Finding) -> str:
    packages = ", ".join(found.packages)
    if not found.image:
        return packages
    image = f"{found.image}, {found.platform}" if found.platform else found.image
    return f"{packages} ({image})"


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
