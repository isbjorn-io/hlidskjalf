# SPDX-License-Identifier: GPL-3.0-only
"""The two pages of the main window: all workspaces, and one opened workspace."""

from __future__ import annotations

from pathlib import Path

from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.models import MergeRequest
from hlidskjalf_core.cluster.service import State as ClusterState
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.cve.overview import Entry as CveEntry
from hlidskjalf_core.cve.overview import entries
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.nodes import drain
from hlidskjalf_core.rating.rules import Rating, evaluate
from hlidskjalf_core.rating.thresholds import Thresholds
from hlidskjalf_core.registry import Entry
from hlidskjalf_core.unchecked import unchecked, unknown
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabBar,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.background import Background
from hlidskjalf.changer import Board
from hlidskjalf.changes import PlansView, ProtocolView
from hlidskjalf.clusters import ClusterView, cluster_label, level_counts, overall_of
from hlidskjalf.dialogs import PRODUCTION_COLOR, PRODUCTION_STYLE, plain_label
from hlidskjalf.i18n import explain, tr
from hlidskjalf.states import describe, describe_rating, describe_report, moment
from hlidskjalf.views import CveView, ServerDetails, UncheckedView, light, now, table

LISTS_DELAY_MS = 200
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
    settings_requested = Signal()
    report_requested = Signal()
    terminal_requested = Signal(str)
    exposed_changed = Signal(str, bool)
    # Without a vulnerability it is about the selected server.
    plan_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.clusters = ClusterView()
        self.clusters.changed.connect(lambda: self._lists_timer.start())
        self.clusters.changed.connect(self._show_details)
        self.hosts: list[Host] = []
        self.states: dict[str, State] = {}
        self.reports: dict[str, Report] = {}
        self.ratings: dict[str, list[Rating]] = {}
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
        self.plan = QPushButton(tr("Plan change…"))
        self.plan.clicked.connect(lambda: self.plan_requested.emit(None))
        self.credentials = QPushButton(tr("Credentials…"))
        self.credentials.clicked.connect(self.credentials_requested)
        self.settings = QPushButton(tr("Settings…"))
        self.settings.clicked.connect(self.settings_requested)
        self.report = QPushButton(tr("Report…"))
        self.report.clicked.connect(self.report_requested)
        self.delete = QPushButton(tr("Delete workspace…"))
        self.delete.clicked.connect(self.delete_requested)

        self.table = table(
            tr("Server"),
            tr("Rating"),
            tr("State"),
            tr("CVEs"),
            tr("Queried"),
            tr("Address"),
            tr("Groups"),
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.summary = plain_label("")
        self.details = ServerDetails()
        self.details.terminal_requested.connect(self.terminal_requested)
        self.details.exposed_changed.connect(self.exposed_changed)
        self.cves = CveView()
        self.cves.merge_requests = self._merge_requests
        self.cves.hints_changed.connect(lambda _: self._collect_cves())
        self.cves.plan_requested.connect(self.plan_requested)
        self.cves.merge_requested.connect(self._merge_requested)
        self.unchecked = UncheckedView()
        self.plans = PlansView()
        self.plans.plan_requested.connect(lambda: self.plan_requested.emit(None))
        self.protocol = ProtocolView()
        # Results often arrive one after the other. The lists are built once for all of them.
        self._lists_timer = QTimer(self, singleShot=True, interval=LISTS_DELAY_MS)
        self._lists_timer.timeout.connect(self._fill_lists)
        self._sorting = Background(self)
        self._sorting_again = False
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
            self.plan,
            self.report,
            self.add,
            self.imports,
            self.remove,
            self.credentials,
            self.settings,
        ):
            tools.addWidget(button)
        tools.addStretch()
        tools.addWidget(self.delete)
        layout = QVBoxLayout(self)
        self.header = QFrame()
        self.header.setObjectName("header")
        self.header.setLayout(head)
        layout.addWidget(self.header)
        layout.addWidget(self.path)
        layout.addWidget(self.problem)
        layout.addWidget(self.refresh_problem)
        layout.addLayout(tools)
        overview = QSplitter(Qt.Orientation.Vertical)
        overview.addWidget(self.table)
        overview.addWidget(self.details)
        overview.setStretchFactor(0, 1)
        overview.setStretchFactor(1, 1)
        first = QWidget()
        inner = QVBoxLayout(first)
        inner.addWidget(self.summary)
        inner.addWidget(overview, 1)
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self._ask_close_tab)
        for widget, title in (
            (first, tr("Servers")),
            (self.clusters, tr("Clusters")),
            (self.cves, tr("CVEs")),
            (self.unchecked, tr("Not checked")),
            (self.plans, tr("Plans")),
            (self.protocol, tr("Log")),
        ):
            index = self.tabs.addTab(widget, title)
            for side in (QTabBar.ButtonPosition.LeftSide, QTabBar.ButtonPosition.RightSide):
                self.tabs.tabBar().setTabButton(index, side, None)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.status)

    def show_workspace(self, workspace: Workspace) -> None:
        self.name.setText(workspace.config.name)
        self.path.setText(str(workspace.root))
        self.production.setVisible(workspace.config.production)
        # Visible in every tab, also in a terminal.
        self.header.setStyleSheet(
            f"#header {{ border: 3px solid {PRODUCTION_COLOR}; }}"
            if workspace.config.production
            else ""
        )
        self.thresholds = workspace.config.thresholds
        self.clusters.thresholds = workspace.config.thresholds
        self.cves.set_llm(workspace.config.llm.enabled)
        self.protocol.set_llm(workspace.config.llm.enabled)
        self.show_ratings()

    def clear(self) -> None:
        self.states = {}
        self.reports = {}
        self.ratings = {}
        self.close_terminals()
        self.tabs.setCurrentIndex(0)
        self.show_hosts([])
        self.clusters.clear()
        self.show_refresh_problem("")

    def show_hosts(self, hosts: list[Host]) -> None:
        selected = self.selected()
        self.hosts = hosts
        self.show_problem("")
        self.table.setRowCount(len(hosts))
        for row, host in enumerate(hosts):
            texts = (host.name, "", "", "", "", host.address, ", ".join(host.groups))
            for column, text in enumerate(texts):
                self.table.setItem(row, column, QTableWidgetItem(text))
            self._fill_state(row)
        self.table.clearSelection()
        for row, host in enumerate(hosts):
            if host.name == selected:
                self.table.selectRow(row)
        self._show_places()
        self._selection_changed()
        self._update_status()

    def show_clusters(
        self,
        listed: list[Cluster],
        states: dict[str, ClusterState],
        reports: dict[str, Report] | None = None,
    ) -> None:
        self.clusters.show_clusters(listed, states, reports)
        self._show_places()
        self._update_buttons()

    def _show_places(self) -> None:
        """For the filter of the vulnerabilities."""
        clusters = [cluster_label(cluster.name) for cluster in self.clusters.clusters]
        self.cves.show_servers([host.name for host in self.hosts] + clusters)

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
        self.clusters.show_ratings()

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
        host = self.hosts[row].name
        state, report = self.states.get(host), self.reports.get(host)
        self.ratings[host] = evaluate(state, report, self.thresholds, now())
        level, *rating = describe_rating(self.ratings[host])
        self.table.item(row, 1).setIcon(light(level))
        for column, (text, details) in enumerate(
            (rating, describe(state), describe_report(report)), start=1
        ):
            self.table.item(row, column).setText(text)
            self.table.item(row, column).setToolTip(details)
        if state:
            self.table.item(row, 4).setText(moment(state.collected_at))
        if host == self.selected():
            self._show_details()
        self._lists_timer.start()

    def _show_details(self) -> None:
        name = self.selected()
        host = next((host for host in self.hosts if host.name == name), None)
        ref = host and drain.match(host.name, host.address, self.clusters.states)
        node = tr("{node} in {cluster}", node=ref.node, cluster=ref.cluster) if ref else ""
        self.details.show_server(host, self.states.get(name), self.ratings.get(name, []), node)

    def _selection_changed(self) -> None:
        self._show_details()
        self._update_buttons()

    # --- lists over all servers ---------------------------------------------

    def _fill_lists(self) -> None:
        names = [host.name for host in self.hosts if host.name in self.ratings]
        self.summary.setText(level_counts(self.ratings[name] for name in names))
        found = [
            (name, entry)
            for name in names
            for entry in unchecked(
                self.states.get(name), self.reports.get(name), self.ratings[name]
            )
        ]
        found += [
            (name, entry)
            for name, ratings in self.clusters.ratings.items()
            for entry in unknown(ratings, self.clusters.reports.get(name))
        ]
        self.unchecked.show_entries(found)
        self._set_title(self.unchecked, tr("Not checked ({count})", count=len(found)))
        # The first tab only shows servers, so the state of the clusters is on their own one.
        level = overall_of(self.clusters.ratings.values())
        self.tabs.setTabIcon(self.tabs.indexOf(self.clusters), light(level) if level else QIcon())
        self._collect_cves()

    def _set_title(self, view: QWidget, title: str) -> None:
        self.tabs.setTabText(self.tabs.indexOf(view), title)

    def _merge_requested(self, place: str, app: str) -> None:
        for cluster in self.clusters.clusters:
            if cluster_label(cluster.name) == place:
                self.clusters.merge_requested.emit(cluster.name, app)

    def _merge_requests(self, place: str) -> list[MergeRequest]:
        for name, state in self.clusters.states.items():
            if cluster_label(name) == place:
                return state.snapshot.merge_requests
        return []

    def _collect_cves(self) -> None:
        """Merging tens of thousands of findings takes too long for the interface thread."""
        if self._sorting.busy:
            self._sorting_again = True
            return
        names = {host.name for host in self.hosts}
        reports = {name: report for name, report in self.reports.items() if name in names}
        # Named apart, because a cluster may have the name of a server.
        reports |= {cluster_label(name): report for name, report in self.clusters.reports.items()}
        exposed = {host.name for host in self.hosts if host.exposed}
        hints = self.cves.hints.isChecked()

        def done(found: list[CveEntry]) -> None:
            if self._sorting_again:
                self._sorting_again = False
                self._collect_cves()
            else:
                self.cves.show_entries(found)

        self._sorting.run(lambda: entries(reports, exposed, hints=hints), done, self._not_sorted)

    def _not_sorted(self, error: Exception) -> None:
        self.show_refresh_problem(
            tr("Vulnerabilities could not be checked.") + "\n" + explain(error)
        )

    # --- terminals ----------------------------------------------------------

    def add_terminal(self, name: str, view: QWidget) -> None:
        # Like a terminal window: exit or logout closes it. After an error it stays open.
        view.session.logged_out.connect(lambda: QTimer.singleShot(0, lambda: self._gone(view)))
        index = self.tabs.addTab(view, name)
        self.tabs.setTabToolTip(index, tr("Terminal on {host}", host=name))
        self.tabs.setCurrentIndex(index)
        view.setFocus()

    def running_terminals(self) -> int:
        return sum(view.session.running for view in self._terminals())

    def close_terminals(self) -> None:
        for view in self._terminals():
            self._close_terminal(view)

    def _terminals(self) -> list[QWidget]:
        widgets = (self.tabs.widget(index) for index in range(self.tabs.count()))
        return [widget for widget in widgets if hasattr(widget, "session")]

    def _gone(self, view: QWidget) -> None:
        if self.tabs.indexOf(view) >= 0:
            self._close_terminal(view)

    def _close_terminal(self, view: QWidget) -> None:
        self.tabs.removeTab(self.tabs.indexOf(view))
        view.shut_down()

    def _ask_close_tab(self, index: int) -> None:
        view = self.tabs.widget(index)
        if not hasattr(view, "session"):
            return
        if not view.session.running or self.confirm_closing(1):
            self._close_terminal(view)

    def confirm_closing(self, count: int) -> bool:
        """Whatever runs in a terminal ends with it, for example an update."""
        answer = QMessageBox.question(
            self,
            tr("Close terminal"),
            tr(
                "Open connections: {count}. Programs running there may be aborted. Close?",
                count=count,
            ),
        )
        return answer == QMessageBox.StandardButton.Yes

    # --- changes ------------------------------------------------------------

    def show_board(self, board: Board) -> None:
        self.plans.show_board(board)
        count = len(board.plans)
        title = tr("Plans ({count})", count=count) if count else tr("Plans")
        self._set_title(self.plans, title)
        self._update_buttons()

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
        anything = bool(self.hosts or self.clusters.clusters)
        self.refresh.setEnabled(not self._collecting and anything)
        self.clusters.set_busy(self._busy)
        self.check.setEnabled(not self._collecting and anything)
        self.cancel.setEnabled(self._collecting)
        self.plan.setEnabled(bool(self.hosts) and self.plans.plan.isEnabled())
        self.cves.set_plannable(self.plan.isEnabled())
        for button in (self.add, self.imports, self.credentials, self.settings, self.delete):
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
