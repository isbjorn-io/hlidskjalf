# SPDX-License-Identifier: GPL-3.0-only
"""The clusters of a workspace: list, details, and the dialogs to add one."""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from hlidskjalf_core.cluster import connection, owners, servers
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.cluster.models import ClusterSnapshot, Node, Owner
from hlidskjalf_core.cluster.service import State
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.rating.clusters import evaluate
from hlidskjalf_core.rating.rules import Rating, overall
from hlidskjalf_core.rating.thresholds import ORDER, Level, Thresholds
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.dialogs import KeyField, _Dialog, plain_label
from hlidskjalf.i18n import explain, say, tr
from hlidskjalf.states import describe_rating, level_word, moment
from hlidskjalf.views import RatingTable, facts_table, fill, light, now, table

WARNING_STYLE = "background: #fff3cd; color: #4d3800; padding: 6px 10px;"


def level_counts(all_ratings: Iterable[list[Rating]]) -> str:
    levels = Counter(overall(ratings) for ratings in all_ratings)
    return "   ".join(f"{level_word(level)}: {levels[level]}" for level in Level if levels[level])


def overall_of(all_ratings: Iterable[list[Rating]]) -> Level | None:
    """The worst of several, None if there are none."""
    levels = {overall(ratings) for ratings in all_ratings}
    return next((level for level in ORDER if level in levels), None)


def cluster_label(name: str) -> str:
    """Where a cluster appears next to servers."""
    return tr("Cluster {name}", name=name)


def default_kubeconfig() -> str:
    path = Path.home() / ".kube" / "config"
    return "~/.kube/config" if path.is_file() else ""


class ClusterView(QWidget):
    add_requested = Signal()
    remove_requested = Signal(str)
    # The login program of this cluster was not agreed to yet.
    allow_requested = Signal(object)
    # Name of a cluster, and whether helm may be used for it.
    helm_requested = Signal(str, bool)
    # Cluster and application whose image is to be updated by merge request.
    merge_requested = Signal(str, str)
    # Name of a cluster whose nodes are to become servers.
    nodes_requested = Signal(str)
    changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.clusters: list[Cluster] = []
        self.states: dict[str, State] = {}
        # Vulnerabilities in the images, by the name of the cluster.
        self.reports: dict[str, Report] = {}
        self.ratings: dict[str, list[Rating]] = {}
        self.thresholds = Thresholds()
        self._busy = False
        self.problem = plain_label("")
        self.problem.setStyleSheet(WARNING_STYLE)
        self.summary = plain_label("")
        # Nodes this app cordoned and did not uncordon, for example after a stuck drain.
        self.cordoned = plain_label("")
        self.cordoned.setStyleSheet(WARNING_STYLE)
        self.cordoned.setVisible(False)
        self.add = QPushButton(tr("Add cluster…"))
        self.add.clicked.connect(self.add_requested)
        self.remove = QPushButton(tr("Remove cluster"))
        self.remove.clicked.connect(lambda: self.remove_requested.emit(self.selected()))
        self.allow = QPushButton(tr("Allow login program…"))
        self.allow.clicked.connect(lambda: self.allow_requested.emit(self._cluster()))
        self.helm = QPushButton(tr("Allow Helm"))
        self.helm.setCheckable(True)
        self.helm.setToolTip(
            tr(
                "Helm keeps its releases in secrets. Only if allowed, the app reads them, "
                "for plans and upgrades of releases."
            )
        )
        self.helm.clicked.connect(lambda on: self.helm_requested.emit(self.selected(), bool(on)))
        self.role = QPushButton(tr("Copy role for reading"))
        self.role.setToolTip(
            tr(
                "A ClusterRole that allows what this app reads and nothing else. "
                "Whoever manages the cluster can create it. The app never does that itself."
            )
        )
        self.role.clicked.connect(lambda: QGuiApplication.clipboard().setText(connection.role()))
        self.nodes = QPushButton(tr("Add nodes as servers…"))
        self.nodes.setToolTip(
            tr("Then their packages and kernel can be updated by SSH, one node after another.")
        )
        self.nodes.clicked.connect(lambda: self.nodes_requested.emit(self.selected()))
        self.table = table(
            tr("Cluster"),
            tr("Rating"),
            tr("State"),
            tr("Version"),
            tr("Nodes"),
            tr("Queried"),
            tr("Context"),
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.title = plain_label("")
        self.title.setStyleSheet("font-size: 13pt;")
        self.reasons = RatingTable()
        self.facts = facts_table()
        self.apps = table(
            tr("Application"), tr("Managed by"), tr("Source"), tr("Open merge requests")
        )
        self.apps.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.apps.itemSelectionChanged.connect(self._update_buttons)
        self.update = QPushButton(tr("Plan update…"))
        self.update.clicked.connect(
            lambda: self.merge_requested.emit(self.selected(), self.selected_app())
        )
        self.merges = table(tr("Application"), tr("Change"), tr("Way"), tr("State"), tr("Since"))
        self.merges.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        # Everything the app changed, by merge request or directly, with the cluster it belongs to.
        self.merge_records: list[tuple[str, tuple[str, ...]]] = []

        tools = QHBoxLayout()
        for button in (self.add, self.remove, self.nodes, self.allow, self.helm, self.role):
            tools.addWidget(button)
        tools.addStretch()
        parts = QSplitter()
        parts.addWidget(self.reasons)
        parts.addWidget(self.facts)
        parts.setStretchFactor(0, 3)
        parts.setStretchFactor(1, 2)
        below = QWidget()
        lower = QVBoxLayout(below)
        lower.setContentsMargins(0, 0, 0, 0)
        lower.addWidget(self.title)
        self.pages = QTabWidget()
        self.pages.addTab(parts, tr("Rating"))
        applications = QWidget()
        column = QVBoxLayout(applications)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self.apps, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.update)
        buttons.addStretch()
        column.addLayout(buttons)
        self.pages.addTab(applications, tr("Applications"))
        self.pages.addTab(self.merges, tr("Changes"))
        lower.addWidget(self.pages, 1)
        whole = QSplitter(Qt.Orientation.Vertical)
        whole.addWidget(self.table)
        whole.addWidget(below)
        whole.setStretchFactor(0, 1)
        whole.setStretchFactor(1, 2)
        layout = QVBoxLayout(self)
        layout.addWidget(self.problem)
        layout.addLayout(tools)
        layout.addWidget(self.summary)
        layout.addWidget(self.cordoned)
        layout.addWidget(whole, 1)
        self.clear()

    def clear(self) -> None:
        self.states = {}
        self.reports = {}
        self.show_clusters([], {})

    def show_clusters(
        self,
        listed: list[Cluster],
        states: dict[str, State],
        reports: dict[str, Report] | None = None,
    ) -> None:
        """The list and older answers. A running query may already have newer ones."""
        self.reports = (reports or {}) | self.reports
        selected = self.selected()
        self.show_problem("")
        self.clusters = listed
        for name, state in states.items():
            known = self.states.get(name)
            if (
                known is None
                or known.snapshot.id != state.snapshot.id
                or known.collected_at < state.collected_at
            ):
                self.states[name] = state
        ids = {cluster.name: cluster.id for cluster in listed}
        self.states = {
            name: state for name, state in self.states.items() if ids.get(name) == state.snapshot.id
        }
        self.reports = {
            name: report for name, report in self.reports.items() if ids.get(name) == report.about
        }
        self.table.setRowCount(len(listed))
        for row, cluster in enumerate(listed):
            for column in range(self.table.columnCount()):
                self.table.setItem(row, column, QTableWidgetItem(""))
            self.table.item(row, 0).setText(cluster.name)
            self.table.item(row, 6).setText(cluster.context)
            self.table.item(row, 6).setToolTip(tr("From {path}", path=cluster.kubeconfig))
        self.table.clearSelection()
        for row, cluster in enumerate(listed):
            if cluster.name == selected or len(listed) == 1:
                self.table.selectRow(row)
        self.show_ratings()

    def show_problem(self, text: str) -> None:
        self.problem.setText(text)
        self.problem.setVisible(bool(text))

    def show_state(self, state: State) -> None:
        # The list may be shorter by now, or a name may belong to another cluster.
        if any((c.name, c.id) == (state.name, state.snapshot.id) for c in self.clusters):
            self.states[state.name] = state
            self.show_ratings()

    def show_report(self, name: str, report: Report) -> None:
        if any((c.name, c.id) == (name, report.about) for c in self.clusters):
            self.reports[name] = report
            self.show_ratings()

    def show_ratings(self) -> None:
        self.ratings = {
            cluster.name: evaluate(
                self.states.get(cluster.name),
                self.thresholds,
                now(),
                self.reports.get(cluster.name),
            )
            for cluster in self.clusters
        }
        for row, cluster in enumerate(self.clusters):
            self._fill(row, cluster.name)
        self.summary.setText(
            level_counts(self.ratings.values())
            or tr("No clusters yet. A cluster is added from a kubeconfig.")
        )
        self._selection_changed()
        self.changed.emit()

    def _fill(self, row: int, name: str) -> None:
        level, text, details = describe_rating(self.ratings[name])
        self.table.item(row, 1).setIcon(light(level))
        self.table.item(row, 1).setText(text)
        self.table.item(row, 1).setToolTip(details)
        if not (state := self.states.get(name)):
            self.table.item(row, 2).setText(tr("not queried yet"))
            return
        s = state.snapshot
        self.table.item(row, 2).setText(tr("reachable") if s.reachable else say(s.error))
        self.table.item(row, 3).setText(s.version)
        self.table.item(row, 4).setText(str(len(s.nodes)) if s.nodes else "")
        self.table.item(row, 5).setText(moment(state.collected_at))

    def selected(self) -> str:
        rows = self.table.selectionModel().selectedRows()
        return self.table.item(rows[0].row(), 0).text() if rows else ""

    def _cluster(self) -> Cluster | None:
        name = self.selected()
        return next((cluster for cluster in self.clusters if cluster.name == name), None)

    def set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._update_buttons()

    def _selection_changed(self) -> None:
        cluster = self._cluster()
        self.title.setText(cluster.name if cluster else tr("Select a cluster to see its details."))
        self.reasons.show_ratings(self.ratings.get(cluster.name, []) if cluster else [])
        state = self.states.get(cluster.name) if cluster else None
        fill(self.facts, _facts(cluster, state) if cluster else ())
        fill(self.apps, _apps(state.snapshot) if state else ())
        name = cluster.name if cluster else None
        fill(self.merges, (row for owner, row in self.merge_records if owner == name))
        self._update_buttons()

    def selected_app(self) -> str:
        row = self.apps.currentRow()
        item = self.apps.item(row, 0) if row >= 0 and self.apps.selectedItems() else None
        return item.text() if item else ""

    def show_cordoned(self, found: list[tuple[str, str, dt.datetime]]) -> None:
        """Nodes left cordoned by an update that did not get to its end."""
        names = ", ".join(
            tr("{node} in {cluster} since {since}", node=node, cluster=cluster, since=moment(since))
            for cluster, node, since in found
        )
        self.cordoned.setText(
            tr(
                "Cordoned by Hlidskjalf and not uncordoned: {names}. Once the cause is "
                "clear: kubectl uncordon with the name of the node.",
                names=names,
            )
            if found
            else ""
        )
        self.cordoned.setVisible(bool(found))

    def show_merges(self, rows: list[tuple[str, tuple[str, ...]]]) -> None:
        """Rows for the table of changes, each with the name of its cluster."""
        self.merge_records = rows
        self._selection_changed()

    def _update_buttons(self) -> None:
        cluster = self._cluster()
        state = self.states.get(cluster.name) if cluster else None
        self.add.setEnabled(not self._busy)
        self.remove.setEnabled(not self._busy and cluster is not None)
        untrusted = state is not None and state.snapshot.error_kind == "untrusted"
        self.allow.setVisible(untrusted)
        self.allow.setEnabled(not self._busy)
        owner = (
            state.snapshot.owners.get(self.selected_app())
            if state and state.snapshot.owners
            else None
        )
        self.update.setEnabled(bool(owner) and not self._busy)
        self.helm.setEnabled(not self._busy and cluster is not None)
        self.helm.setChecked(bool(cluster and cluster.helm))
        self.nodes.setEnabled(not self._busy and bool(state and state.snapshot.nodes))


def _apps(snapshot: ClusterSnapshot) -> Iterable[tuple[str, str, str, str]]:
    """Who manages each application, where it comes from, and what is waiting for it."""
    requests: dict[str, list[str]] = {}
    for request in snapshot.merge_requests:
        line = f"!{request.iid} {request.title}"
        line += f" ({request.author})" if request.author else ""
        for app in request.apps:
            requests.setdefault(app, []).append(line)
    for app, owner in (snapshot.owners or {}).items():
        yield app, owner_text(owner), _sources(owner), "\n".join(requests.get(app, ()))


def owner_text(owner: Owner) -> str:
    if owner.tool == owners.UNCLEAR:
        return tr("unclear: {reason}", reason=say(owner.doubt) if owner.doubt else "")
    if not owner.tool:
        return tr("nobody")
    text = " ".join(filter(None, (owner.tool, owner.kind, owner.name)))
    if owner.chart:
        text += f" ({owner.chart})"
    if owner.defined_in:
        text += "\n" + tr("defined by {owner}", owner=owner_text(owner.defined_in))
    return text


def _sources(owner: Owner) -> str:
    lines = []
    for place in owner.sources:
        where = place.path or place.chart
        line = f"{place.repo} {where}".strip()
        lines.append(f"{line} @ {place.revision}" if place.revision else line)
    return "\n".join(lines)


def _facts(cluster: Cluster, state: State | None) -> Iterable[tuple[str, str]]:
    yield tr("kubeconfig"), cluster.kubeconfig
    yield tr("Context"), cluster.context
    if state is None or not state.snapshot.reachable:
        return
    s = state.snapshot
    yield tr("Address"), s.server
    yield tr("Version"), s.version
    counts = tr("{apps} with {pods} pods", apps=s.workloads, pods=s.pods)
    yield tr("Applications"), counts
    if s.images is not None:
        unusable = sum(bool(image.problem) for image in s.images)
        yield (
            tr("Images"),
            tr(
                "{count} by architecture, not examinable: {unusable}",
                count=len(s.images),
                unusable=unusable,
            ),
        )
    if s.tools:
        yield tr("GitOps"), ", ".join(s.tools)
    for node in s.nodes:
        role = tr("Control plane") if node.control_plane else tr("Worker")
        yield (
            tr("Node {name}", name=node.name),
            f"{role}, {node.version}, {node.architecture}\n{node.system}, {node.kernel}",
        )


class NodeServersDialog(_Dialog):
    """Which nodes of a cluster become servers, and how SSH reaches them."""

    def __init__(
        self, cluster: str, nodes: list[Node], hosts: list[Host], parent: QWidget | None = None
    ) -> None:
        super().__init__(tr("Add nodes of {cluster} as servers", cluster=cluster), parent)
        self.setMinimumWidth(640)
        self.nodes = sorted(nodes, key=lambda node: node.name)
        self.table = table(tr("Node"), tr("Address"), tr("Note"))
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setRowCount(len(self.nodes))
        self.addresses: list[QComboBox] = []
        for row, node in enumerate(self.nodes):
            item = QTableWidgetItem(node.name)
            known, obstacle = servers.server_of(node, hosts), servers.obstacle(node)
            if known or obstacle:
                item.setFlags(Qt.ItemFlag.NoItemFlags)
                item.setCheckState(Qt.CheckState.Checked if known else Qt.CheckState.Unchecked)
            else:
                item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Checked)
            self.table.setItem(row, 0, item)
            choice = QComboBox()
            choice.setEditable(True)
            first = servers.address(node)
            choice.addItems([first, *(a for a in node.addresses if a != first)] if first else [])
            choice.setEnabled(not (known or obstacle))
            self.addresses.append(choice)
            self.table.setCellWidget(row, 1, choice)
            note = (
                tr("already the server {name}", name=known)
                if known
                else say(obstacle)
                if obstacle
                else tr("control plane")
                if node.control_plane
                else ""
            )
            self.table.setItem(row, 2, QTableWidgetItem(note))
        self.user, self.groups = QLineEdit(), QLineEdit(servers.group(cluster))
        self.groups.setPlaceholderText(tr("separated by commas"))
        self.port = QSpinBox()
        self.port.setRange(0, 65535)
        self.port.setSpecialValueText(tr("Default"))
        self.key = KeyField()
        form = QFormLayout()
        form.addRow(tr("User:"), self.user)
        form.addRow(tr("Port:"), self.port)
        form.addRow(tr("SSH key:"), self.key)
        form.addRow(tr("Groups:"), self.groups)
        self.body.addWidget(self.table, 1)
        self.body.addLayout(form)
        self.body.addWidget(
            plain_label(
                tr(
                    "The same user, port and key apply to every node chosen. Fields left empty "
                    "are taken from the SSH configuration. The cluster itself is not changed."
                )
            )
        )
        self.body.addWidget(self.buttons)
        self.table.itemChanged.connect(lambda _: self._validate())
        self._validate()

    def _chosen(self) -> list[int]:
        return [
            row
            for row in range(self.table.rowCount())
            if self.table.item(row, 0).flags() & Qt.ItemFlag.ItemIsEnabled
            and self.table.item(row, 0).checkState() == Qt.CheckState.Checked
        ]

    def _validate(self) -> None:
        self.ok.setEnabled(bool(self._chosen()))

    def hosts(self) -> list[Host]:
        groups = tuple(g for g in re.split(r"[,\s]+", self.groups.text()) if g)
        return [
            Host(
                name=self.nodes[row].name,
                address=self.addresses[row].currentText().strip(),
                user=self.user.text().strip(),
                port=self.port.value() or None,
                groups=groups,
                key=self.key.text(),
            )
            for row in self._chosen()
        ]


class AddClusterDialog(_Dialog):
    """Asks for a kubeconfig, shows what is in it, and lets the user agree to login programs."""

    path_changed = Signal(str)

    def __init__(self, taken: set[str], parent: QWidget | None = None) -> None:
        super().__init__(tr("Add cluster"), parent)
        self._taken = taken
        self._contexts: list[Context] = []
        self.file = QLineEdit()
        self.file.editingFinished.connect(self._file_edited)
        self.file.textChanged.connect(lambda _: self._validate())
        choose = QPushButton(tr("Choose…"))
        choose.setAutoDefault(False)
        choose.clicked.connect(self._choose)
        row = QHBoxLayout()
        row.addWidget(self.file)
        row.addWidget(choose)
        self.contexts = QComboBox()
        self.contexts.currentIndexChanged.connect(self._context_changed)
        self.server = plain_label("")
        self.name = QLineEdit()
        self.name.textChanged.connect(self._validate)
        form = QFormLayout()
        form.addRow(tr("kubeconfig:"), row)
        form.addRow(tr("Context:"), self.contexts)
        form.addRow(tr("Address:"), self.server)
        form.addRow(tr("Name:"), self.name)
        self.program = plain_label("")
        self.allowed = QCheckBox(tr("Allow this program"))
        self.allowed.toggled.connect(self._validate)
        self.problem = plain_label("")
        self.body.addLayout(form)
        self.body.addWidget(
            plain_label(
                tr(
                    "Only the path and the context are stored in the workspace. "
                    "The app only reads from the cluster and never uses the active context."
                )
            )
        )
        for widget in (self.program, self.allowed, self.problem, self.buttons):
            self.body.addWidget(widget)
        self._asked = ""
        self._context_changed()

    def start(self, path: str) -> None:
        self.file.setText(path)
        self._file_edited()

    def _choose(self) -> None:
        start = str(Path.home() / ".kube")
        if path := QFileDialog.getOpenFileName(self, tr("Choose kubeconfig"), start)[0]:
            self.start(_shortened(path))

    def path(self) -> str:
        return self.file.text().strip()

    def context(self) -> Context | None:
        return self.contexts.currentData()

    def _file_edited(self) -> None:
        if self.path() == self._asked:
            return
        self._asked = self.path()
        self.contexts.clear()
        self.problem.setText("")
        if self._asked:
            self.path_changed.emit(self._asked)

    def show_contexts(self, path: str, found: list[Context] | Exception) -> None:
        if path != self._asked:
            return  # another file was chosen in the meantime
        self.contexts.clear()
        if isinstance(found, Exception):
            self.problem.setText(explain(found))
        elif not found:
            self.problem.setText(tr("This kubeconfig has no context."))
        else:
            for context in found:
                self.contexts.addItem(context.name, context)

    def _context_changed(self) -> None:
        context = self.context()
        self.server.setText(context.server if context else "")
        self.name.setText(context.name if context else "")
        program = context.shown_command if context else ""
        self.program.setText(_program_text(program) if program else "")
        self.program.setVisible(bool(program))
        self.allowed.setVisible(bool(program))
        self.allowed.setChecked(False)
        self._validate()

    def _validate(self) -> None:
        context, name = self.context(), self.name.text().strip()
        if name in self._taken:
            self.problem.setText(tr("{name} is already in the list.", name=name))
        elif context:
            self.problem.setText("")
        agreed = bool(context) and (not context.command or self.allowed.isChecked())
        # The contexts could still be those of the file that was entered before.
        current = self.path() == self._asked
        self.ok.setEnabled(agreed and current and bool(name) and name not in self._taken)


class AllowDialog(_Dialog):
    def __init__(self, name: str, context: Context, parent: QWidget | None = None) -> None:
        super().__init__(tr("Login program of {name}", name=name), parent)
        self.program = plain_label(_program_text(context.shown_command))
        self.body.addWidget(self.program)
        self.body.addWidget(self.buttons)
        self.ok.setText(tr("Allow"))
        self.ok.setEnabled(bool(context.command))
        self.buttons.button(self.buttons.StandardButton.Cancel).setDefault(True)


def _program_text(command: str) -> str:
    return tr(
        "To log in, this kubeconfig starts a program on your computer with your rights:\n\n"
        "{command}\n\nOnly allow it if you know where the kubeconfig comes from. "
        "If the call changes, the app asks again.",
        command=command,
    )


def _shortened(path: str) -> str:
    """With "~", so that the file fits for colleagues with another user name."""
    try:
        return f"~/{Path(path).relative_to(Path.home())}"
    except ValueError:
        return path
