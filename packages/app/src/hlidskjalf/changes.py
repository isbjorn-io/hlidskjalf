# SPDX-License-Identifier: GPL-3.0-only
"""The views for plans, running changes and what was recorded about them."""

from __future__ import annotations

from collections.abc import Iterable
from typing import get_args

from hlidskjalf_core.change.models import Check, FollowUp, Plan, Preflight
from hlidskjalf_core.change.protocol import Record, ServerRecord
from hlidskjalf_core.change.rollout import Phase
from hlidskjalf_core.rating.thresholds import Level
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFontDatabase
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.changer import Board, Run, blocked
from hlidskjalf.dialogs import plain_label
from hlidskjalf.i18n import explain, say, tr
from hlidskjalf.states import (
    check_title,
    cve_reason,
    effect,
    end_text,
    job_word,
    moment,
    phase_word,
    plan_notes,
    plan_title,
    result_level,
    result_word,
    severity_word,
    skip_word,
)
from hlidskjalf.views import fill, light, table

REMOVAL_BACKGROUND, REMOVAL_TEXT = "#f9dedc", "#410e0b"
BAR_STYLE = "#bar { background: #d7e3ff; } #bar QLabel { color: #001b3f; }"
FAILED_STYLE = "#bar { background: #f9dedc; } #bar QLabel { color: #410e0b; }"


def _sized(widget: QTableWidget, stretch: int) -> QTableWidget:
    """Every column as wide as its text, and one that takes the rest."""
    header = widget.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return widget


def _long(widget: QTableWidget) -> QTableWidget:
    """For thousands of rows, whose heights take too long to measure."""
    widget.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
    widget.horizontalHeader().setResizeContentsPrecision(200)
    widget.setWordWrap(False)
    return widget


class PlanDetails(QTabWidget):
    """Everything about the change of one server."""

    def __init__(self) -> None:
        super().__init__()
        self.notes = plain_label("")
        self.notes.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.checks = _sized(table(tr("Check"), tr("Result"), tr("Details")), 2)
        titles = (tr("Package"), tr("Change"), tr("Installed"), tr("New"), tr("Source"))
        self.packages = _long(_sized(table(*titles), 4))
        titles = (tr("CVE"), tr("Severity"), tr("Package"), tr("Effect"))
        self.cves = _long(_sized(table(*titles), 3))
        self.after = _sized(table(tr("Check"), tr("Result"), tr("Details")), 2)
        self.output = QPlainTextEdit(readOnly=True)
        self.output.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self._shown: tuple[object, ...] = ()
        first = QWidget()
        layout = QVBoxLayout(first)
        layout.addWidget(self.notes)
        layout.addWidget(self.checks, 1)
        self.addTab(first, tr("Checks"))
        self.addTab(self.packages, tr("Packages"))
        self.addTab(self.cves, tr("CVEs"))
        self.addTab(self.after, tr("After the change"))
        self.addTab(self.output, tr("Output"))
        self.show_plan(None)

    def show_plan(
        self,
        plan: Plan | None,
        checked: Preflight | None = None,
        follow_up: FollowUp | None = None,
        output: str = "",
        notes: Iterable[str] = (),
        *,
        reboot: bool = False,
    ) -> None:
        notes = list(notes)
        shown = (plan, checked, follow_up, output, notes)
        if shown == self._shown:
            return  # keeps the position in long lists
        if not self._shown or plan != self._shown[0]:
            self._show_packages(plan)
            self._show_cves(plan)
        self._shown = shown
        lines = [*(plan_notes(plan, reboot=reboot) if plan else ()), *notes]
        if plan and checked:
            lines.append(tr("Checked: {time}", time=moment(checked.checked_at)))
        self.notes.setText("\n".join(lines))
        fill_checks(self.checks, checked.checks if checked else ())
        fill_checks(self.after, follow_up.checks if follow_up else ())
        self.setTabVisible(3, follow_up is not None)
        self.setTabVisible(4, bool(output))
        if output != self.output.toPlainText():
            self.output.setPlainText(output)
            self.output.verticalScrollBar().setValue(self.output.verticalScrollBar().maximum())

    def _show_packages(self, plan: Plan | None) -> None:
        actions = {
            "install": tr("new"),
            "upgrade": tr("update"),
            "remove": tr("will be removed"),
        }
        # What disappears must not be hidden among hundreds of updates.
        changes = sorted(plan.changes, key=lambda c: c.action != "remove") if plan else []
        rows = [(c.name, actions[c.action], c.old, c.new, c.origin) for c in changes]
        if plan:
            rows += [(s.name, tr("not updated"), "", "", skip_word(s.reason)) for s in plan.skipped]
        fill(self.packages, rows)
        for row, change in enumerate(changes):
            if change.action == "remove":
                for column in range(self.packages.columnCount()):
                    item = self.packages.item(row, column)
                    item.setBackground(QBrush(QColor(REMOVAL_BACKGROUND)))
                    item.setForeground(QBrush(QColor(REMOVAL_TEXT)))
        self.setTabVisible(1, bool(plan and plan.action == "update"))

    def _show_cves(self, plan: Plan | None) -> None:
        rows = []
        if plan and plan.compared:
            groups = (
                (plan.fixed, tr("fixed")),
                (plan.after_reboot, tr("fixed after a reboot")),
                (plan.remaining, tr("stays open")),
            )
            for cves, word in groups:
                for cve in cves:
                    reason = cve_reason(cve)
                    text = f"{word}: {reason}" if reason else word
                    rows.append((cve.id, severity_word(cve.severity), cve.package, text))
        fill(self.cves, rows)
        self.setTabVisible(2, bool(rows))


def fill_checks(widget: QTableWidget, checks: Iterable[Check]) -> None:
    checks = list(checks)
    rows = ((check_title(c.name), result_word(c.result), say(c.text)) for c in checks)
    fill(widget, rows)
    for row, check in enumerate(checks):
        widget.item(row, 1).setIcon(light(result_level(check.result)))


def preflight_text(checked: Preflight | None) -> str:
    if checked is None:
        return tr("not checked")
    if checked.blocked:
        titles = ", ".join(check_title(check.name) for check in checked.blocked)
        return tr("blocked: {names}", names=titles)
    if checked.open:
        return tr("passed, open points: {count}", count=len(checked.open))
    return tr("passed")


class PlansView(QWidget):
    """What is planned, in the order in which it is carried out, and what is running."""

    plan_requested = Signal()
    check_requested = Signal(list)
    discard_requested = Signal(str)
    move_requested = Signal(str, int)
    approve_requested = Signal()
    cancel_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.board: Board | None = None
        self._filling = False
        self.running = _sized(table(tr("Server"), tr("Step"), tr("Details")), 2)
        self.running.itemSelectionChanged.connect(self._running_selected)
        titles = (tr("Server"), tr("Plan"), tr("CVEs"), tr("Checks"), tr("Reboot"), tr("State"))
        self.table = _sized(table(*titles), 5)
        self.table.itemChanged.connect(self._ticked)
        self.table.itemSelectionChanged.connect(self._plan_selected)
        self.note = plain_label("")
        self.details = PlanDetails()
        self.monitor = RunMonitor()

        self.plan = QPushButton(tr("Plan change…"))
        self.plan.clicked.connect(self.plan_requested)
        self.check = QPushButton(tr("Check again"))
        self.check.setToolTip(tr("Looks at the ticked servers again. Nothing is changed."))
        self.check.clicked.connect(lambda: self.check_requested.emit(self.board.chosen()))
        self.cancel = QPushButton(tr("Stop"))
        self.cancel.clicked.connect(self.cancel_requested)
        self.up, self.down = QPushButton(tr("Move up")), QPushButton(tr("Move down"))
        self.up.clicked.connect(lambda: self._move(-1))
        self.down.clicked.connect(lambda: self._move(1))
        self.discard = QPushButton(tr("Discard"))
        self.discard.clicked.connect(lambda: self.discard_requested.emit(self.selected()))
        self.approve = QPushButton(tr("Approve and carry out…"))
        self.approve.clicked.connect(self.approve_requested)
        tools = QHBoxLayout()
        for button in (self.plan, self.check, self.cancel, self.up, self.down, self.discard):
            tools.addWidget(button)
        tools.addStretch()
        tools.addWidget(self.approve)

        upper = QWidget()
        inner = QVBoxLayout(upper)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.addWidget(self.monitor)
        inner.addWidget(self.running, 1)
        inner.addLayout(tools)
        inner.addWidget(self.note)
        inner.addWidget(self.table, 1)
        parts = QSplitter(Qt.Orientation.Vertical)
        parts.addWidget(upper)
        parts.addWidget(self.details)
        parts.setStretchFactor(0, 1)
        parts.setStretchFactor(1, 1)
        QVBoxLayout(self).addWidget(parts)
        self._update_buttons()

    def selected(self) -> str:
        return _selected(self.table)

    def show_board(self, board: Board) -> None:
        self.board = board
        plan, running = self.selected(), _selected(self.running)
        self._filling = True
        self._show_running(board.run)
        self._show_plans(board)
        for widget, name in ((self.table, plan), (self.running, running)):
            widget.clearSelection()
            for row in range(widget.rowCount()):
                if widget.item(row, 0).text() == name:
                    widget.selectRow(row)
        self._filling = False
        if not self.selected() and not _selected(self.running):
            # What is running comes first, it may need attention.
            (self.running if board.run and board.run.hosts else self.table).selectRow(0)
        self._show_details()
        self._update_buttons()

    def _show_running(self, run: Run | None) -> None:
        self.monitor.show_run(run)
        self.running.setVisible(run is not None)
        fill(self.running, (_running_row(run, host) for host in run.hosts) if run else ())

    def _show_plans(self, board: Board) -> None:
        hosts = list(dict.fromkeys([*board.plans, *board.working, *board.problems]))
        rows = []
        for host in hosts:
            plan = board.plans.get(host)
            checked = board.preflight(host)
            state = ""
            if host in board.working:
                planning = board.working[host] == "planning"
                state = tr("being planned") if planning else tr("checking")
            elif host in board.problems:
                state = explain(board.problems[host])
            texts = (plan_title(plan), effect(plan)) if plan else ("", "")
            shown = preflight_text(checked) if plan and plan.executable else ""
            rows.append((host, *texts, shown, "", state))
        fill(self.table, rows)
        for row, host in enumerate(hosts):
            plan = board.plans.get(host)
            if plan and plan.executable:
                self._tick(row, 0, host not in board.excluded)
                self._tick(row, 4, host in board.reboots)
                if checked := board.preflight(host):
                    levels = [result_level(check.result) for check in checked.checks]
                    worst = min(levels, key=list(Level).index, default=Level.UNKNOWN)
                    self.table.item(row, 3).setIcon(light(worst))

    def _tick(self, row: int, column: int, on: bool) -> None:
        item = self.table.item(row, column)
        item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
        item.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def _ticked(self, item: QTableWidgetItem) -> None:
        if self._filling:
            return
        host = self.table.item(item.row(), 0).text()
        on = item.checkState() == Qt.CheckState.Checked
        names, member = (
            (self.board.excluded, not on) if item.column() == 0 else (self.board.reboots, on)
        )
        (names.add if member else names.discard)(host)
        self._update_buttons()

    def _move(self, step: int) -> None:
        self.move_requested.emit(self.selected(), step)

    def _running_selected(self) -> None:
        self._select_only(self.running, self.table)

    def _plan_selected(self) -> None:
        self._select_only(self.table, self.running)

    def _select_only(self, chosen: QTableWidget, other: QTableWidget) -> None:
        """The details belong to one row, so only one of the two lists has a selection."""
        if self._filling:
            return
        if _selected(chosen):
            self._filling = True
            other.clearSelection()
            self._filling = False
        self._show_details()
        self._update_buttons()

    def _show_details(self) -> None:
        board = self.board
        if board is None:
            return
        if board.run and (host := _selected(self.running)):
            news = board.run.progress.get(host)
            self.details.show_plan(
                board.run.plans.get(host),
                board.run.preflights.get(host),
                news.follow_up if news else None,
                board.run.outputs.get(host, ""),
            )
            return
        host = self.selected()
        self.details.show_plan(board.plans.get(host), board.preflight(host))

    def _update_buttons(self) -> None:
        board, host = self.board, self.selected()
        busy = bool(board and board.working)
        free = bool(board and not board.running and not busy)
        chosen = board.chosen() if board else []
        order = list(board.plans) if board else []
        self.plan.setEnabled(free)
        self.check.setEnabled(free and bool(chosen))
        self.cancel.setEnabled(busy)
        self.up.setEnabled(free and host in order[1:])
        self.down.setEnabled(free and host in order[:-1])
        known = bool(board and (host in board.plans or host in board.problems))
        self.discard.setEnabled(free and known)
        # A server that was not checked yet is checked first, so it does not count here.
        stopped = [h for h in blocked(board, chosen) if board.preflight(h)] if board else []
        self.approve.setEnabled(free and bool(chosen) and not stopped)
        note = ""
        if stopped:
            note = tr(
                "The checks do not allow a change of: {names}. Untick these servers, or "
                "remove the cause and check again.",
                names=", ".join(stopped),
            )
        elif board and not board.plans and not board.working:
            note = tr("There is no plan. Nothing is changed without one.")
        elif order:
            note = tr(
                "The servers are changed one after the other, from top to bottom. "
                "The next one only begins if the one before is fine afterwards."
            )
        self.note.setText(note)


class RunMonitor(QWidget):
    """How far a change has got, and what the servers print meanwhile."""

    def __init__(self) -> None:
        super().__init__()
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.step = plain_label("")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.log.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        lines = self.log.fontMetrics().lineSpacing()
        self.log.setFixedHeight(lines * 10 + 12)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.step)
        layout.addWidget(self.bar)
        layout.addWidget(self.log)
        self.hide()

    def show_run(self, run: Run | None) -> None:
        self.setVisible(run is not None and not run.resumed)
        if run is None or run.resumed:
            return
        self.bar.setValue(round(run_fraction(run) * 1000))
        self.bar.setFormat(f"{round(run_fraction(run) * 100)} %")
        self.step.setText(run_text(run))
        text = run_log(run)
        if text == self.log.toPlainText():
            return
        scroll = self.log.verticalScrollBar()
        # Whoever scrolled up to read is not pulled down again.
        following = scroll.value() >= scroll.maximum() - 2
        kept = scroll.value()
        self.log.setPlainText(text)
        scroll.setValue(scroll.maximum() if following else kept)


# The steps of one server in the order they come. Not every change has all of them.
_PHASES: tuple[str, ...] = get_args(Phase)
# Enough to see what happens. The whole output is in the log of the change afterwards.
LOG_TAIL = 200_000


def run_fraction(run: Run) -> float:
    """How far the servers of a change have got, from 0 to 1."""
    if not run.hosts:
        return 1.0 if run.finished else 0.0
    done = 0.0
    for host in run.hosts:
        news = run.progress.get(host)
        if news is None:
            continue
        if host != run.current or (run.finished and run.end and run.end.state == "done"):
            done += 1
        else:
            done += (_PHASES.index(news.phase) + 1) / (len(_PHASES) + 1)
    return min(done / len(run.hosts), 1.0)


def run_log(run: Run) -> str:
    """The steps with their time, and after the change step what the package manager printed."""
    lines, shown = [], set()
    for at, host, phase in run.steps:
        lines.append(f"{at.astimezone():%H:%M:%S}  {host}: {phase_word(phase)}")
        if phase == "updating" and host not in shown:
            shown.add(host)
            output = run.outputs.get(host, "").rstrip().splitlines()
            lines += [f"    {line}" for line in output] or [f"    {tr('(no output yet)')}"]
    if run.finished and run.ended_at:
        lines.append(f"{run.ended_at.astimezone():%H:%M:%S}  {run_text(run)}")
    return "\n".join(lines)[-LOG_TAIL:]


def _selected(widget: QTableWidget) -> str:
    rows = widget.selectionModel().selectedRows()
    return widget.item(rows[0].row(), 0).text() if rows else ""


def _running_row(run: Run, host: str) -> tuple[str, str, str]:
    news = run.progress.get(host)
    ended = run.end.host == host if run.end else False
    if news is None:
        return host, tr("not started") if run.finished else tr("waiting"), ""
    if news.follow_up:
        found = news.follow_up
        if found.passed:
            open_points = [c for c in found.checks if result_level(c.result) is not Level.GREEN]
            return host, tr("finished"), "\n".join(say(check.text) for check in open_points)
        return host, tr("failed"), "\n".join(say(check.text) for check in found.problems)
    detail = ""
    if news.status:
        detail = job_word(news.status.state)
        if news.status.reason:
            detail += f": {news.status.reason}"
    if ended:
        return host, tr("ended"), end_text(run.end)
    if run.finished and news.phase != "unblocking":
        return host, tr("ended"), detail
    if news.phase == "unblocking" and run.finished:
        return host, tr("finished"), ""
    return host, phase_word(news.phase), detail


# How an update can end that an LLM may help to explain.
FAILED = ("failed", "interrupted")


class ProtocolView(QWidget):
    """What was approved and what became of it. Nothing here can be changed."""

    server_requested = Signal(object)
    classify_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.records: list[Record] = []
        self._llm = False
        self.classify = QPushButton(tr("Classify failure with LLM…"))
        self.classify.clicked.connect(lambda: self.classify_requested.emit(self.server()))
        self.classify.hide()
        self.table = _sized(table(tr("Approved"), tr("By"), tr("Servers"), tr("Result")), 3)
        self.table.itemSelectionChanged.connect(self._record_selected)
        self.servers = _sized(table(tr("Server"), tr("Change"), tr("Reboot"), tr("Afterwards")), 3)
        self.servers.itemSelectionChanged.connect(self._server_selected)
        self.details = PlanDetails()
        parts = QSplitter(Qt.Orientation.Vertical)
        for part in (self.table, self.servers, self.details):
            parts.addWidget(part)
        parts.setStretchFactor(2, 2)
        layout = QVBoxLayout(self)
        layout.addWidget(parts)
        below = QHBoxLayout()
        below.addStretch(1)
        below.addWidget(self.classify)
        layout.addLayout(below)

    def set_llm(self, on: bool) -> None:
        self._llm = on
        self._update_classify()

    def _update_classify(self) -> None:
        server = self.server()
        self.classify.setVisible(self._llm)
        self.classify.setEnabled(bool(server and server.state in FAILED))

    def show_records(self, records: list[Record]) -> None:
        record, server = self.record(), self.server()
        if records and records[0].approval.id not in {r.approval.id for r in self.records}:
            record = None  # a new one is what the user wants to see
        self.records = records
        fill(
            self.table,
            (
                (
                    moment(entry.approval.approved_at),
                    entry.approval.user,
                    ", ".join(server.host for server in entry.servers),
                    record_text(entry),
                )
                for entry in records
            ),
        )
        self.table.clearSelection()
        for row, entry in enumerate(records):
            if record and entry.approval.id == record.approval.id:
                self.table.selectRow(row)
                for number, found in enumerate(entry.servers):
                    if server and found.host == server.host:
                        self.servers.selectRow(number)
        if not self.record() and records:
            self.table.selectRow(0)
        if not records:
            self._record_selected()

    def record(self) -> Record | None:
        rows = self.table.selectionModel().selectedRows()
        return self.records[rows[0].row()] if rows else None

    def server(self) -> ServerRecord | None:
        entry, rows = self.record(), self.servers.selectionModel().selectedRows()
        return entry.servers[rows[0].row()] if entry and rows else None

    def _record_selected(self) -> None:
        entry = self.record()
        fill(self.servers, (_server_row(server) for server in entry.servers) if entry else ())
        self.servers.clearSelection()
        if entry:
            self.servers.selectRow(0)
        else:
            self.details.show_plan(None)

    def _server_selected(self) -> None:
        self._update_classify()
        if server := self.server():
            self.server_requested.emit(server)

    def show_server(self, server: ServerRecord, plan: Plan | None, output: str) -> None:
        if server is not self.server():
            return  # another one was selected in the meantime
        node = _node_notes(server)
        notes = node[:1]
        if server.started_at:
            notes.append(tr("Started: {time}", time=moment(server.started_at)))
        if server.finished_at:
            notes.append(tr("Ended: {time}", time=moment(server.finished_at)))
        if server.reboot_at:
            notes.append(tr("Reboot started: {time}", time=moment(server.reboot_at)))
        notes += node[1:]
        if server.unblocked:
            notes.append(tr("The block of the kernel module was removed."))
        elif server.unblock_reason:
            notes.append(say(server.unblock_reason))
        checked = server.preflight or server.approved
        rebooted = server.rebooted_at is not None
        self.details.show_plan(plan, checked, server.follow_up, output, notes, reboot=rebooted)


def _node_notes(server: ServerRecord) -> list[str]:
    """What happened to the node that the server is. The first line comes before the update."""
    node, drained = server.node, server.drained
    if node is None or drained is None or server.cordoned_at is None:
        return []
    if drained.skipped:
        return [tr("Only node of {cluster}: there was no drain.", cluster=node.cluster)]
    notes = [
        tr(
            "Node {node} in {cluster} cordoned and drained: {time}",
            node=node.node,
            cluster=node.cluster,
            time=moment(server.cordoned_at),
        )
    ]
    if server.uncordoned_at:
        if drained.was_cordoned:
            notes.append(tr("The node was cordoned before and stays so."))
        else:
            notes.append(
                tr(
                    "Node uncordoned, its pods run again: {time}",
                    time=moment(server.uncordoned_at),
                )
            )
    elif server.left_cordoned:
        notes.append(tr("The node is still cordoned."))
    return notes


def record_text(record: Record) -> str:
    if record.end:
        return end_text(record.end)
    if record.began_at:
        return tr("There is no end yet: it is still running, or the app was cut off.")
    return tr("not started")


def _server_row(server: ServerRecord) -> tuple[str, str, str, str]:
    change = job_word(server.state)
    if server.reason:
        change += f": {server.reason}"
    reboot = tr("no")
    if server.reboot:
        reboot = tr("approved, not started")
    if server.reboot_at:
        reboot = tr("carried out") if server.rebooted_at else tr("started, end unknown")
    after = ""
    if server.follow_up:
        problems = "; ".join(say(check.text) for check in server.follow_up.problems)
        after = tr("passed") if server.follow_up.passed else problems or tr("incomplete")
    elif server.unfinished:
        after = tr("not checked yet")
    return server.host, change, reboot, after


class RunBar(QWidget):
    """Running changes of all workspaces. It stays visible whatever is open."""

    open_requested = Signal(object)
    stop_requested = Signal(str)
    dismiss_requested = Signal(str)
    look_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[str, _RunRow] = {}
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(1)
        self.hide()

    def show_runs(self, runs: list[Run]) -> None:
        wanted = {run.workspace.id: run for run in runs}
        for name in [name for name in self.rows if name not in wanted]:
            row = self.rows.pop(name)
            row.hide()
            row.deleteLater()
        for name, run in wanted.items():
            if name not in self.rows:
                self.rows[name] = _RunRow(self)
                self._layout.addWidget(self.rows[name])
            self.rows[name].show_run(run)
        self.setVisible(bool(wanted))


class _RunRow(QFrame):
    def __init__(self, bar: RunBar) -> None:
        super().__init__()
        self.run: Run | None = None
        self.setObjectName("bar")
        self.text = plain_label("")
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setFixedWidth(160)
        self.open = QPushButton(tr("Show"))
        self.open.clicked.connect(lambda: bar.open_requested.emit(self.run))
        self.stop = QPushButton(tr("Stop"))
        self.stop.clicked.connect(lambda: bar.stop_requested.emit(self.run.workspace.id))
        self.look = QPushButton(tr("Look again"))
        self.look.clicked.connect(lambda: bar.look_requested.emit(self.run.workspace))
        self.dismiss = QPushButton(tr("Close"))
        self.dismiss.clicked.connect(lambda: bar.dismiss_requested.emit(self.run.workspace.id))
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 4, 10, 4)
        layout.addWidget(self.text, 1)
        layout.addWidget(self.bar)
        for button in (self.open, self.stop, self.look, self.dismiss):
            layout.addWidget(button)

    def show_run(self, run: Run) -> None:
        self.run = run
        stopping = run.control.stop.is_set()
        self.text.setText(f"{run_title(run)}: {run_text(run)}")
        self.bar.setVisible(not run.finished and not run.resumed)
        self.bar.setValue(round(run_fraction(run) * 1000))
        self.bar.setFormat(f"{round(run_fraction(run) * 100)} %")
        self.stop.setVisible(not run.finished)
        self.stop.setEnabled(not stopping)
        self.stop.setToolTip(
            tr("The current server is finished first. The ones after it are not touched.")
        )
        self.look.setVisible(run.finished and run.left)
        self.dismiss.setVisible(run.finished)
        failed = run.finished and (
            run.problem is not None or run.left or bool(run.end and run.end.state != "done")
        )
        self.setStyleSheet(FAILED_STYLE if failed else BAR_STYLE)


def run_title(run: Run) -> str:
    marker = f" [{tr('PRODUCTION')}]" if run.workspace.config.production else ""
    return run.workspace.config.name + marker


def run_text(run: Run) -> str:
    if run.finished:
        if run.problem:
            return explain(run.problem)
        if run.end:
            return end_text(run.end)
        if run.left:
            return tr("It is still unknown how an earlier change ended.")
        return tr("An earlier change has ended. Its result is in the log.")
    if run.resumed:
        text = tr("Looking up how an earlier change ended.")
        return f"{text} {run.current}".strip()
    stopping = run.control.stop.is_set()
    if not run.current:
        text = tr("The change begins.")
        return f"{text} {tr('No further server begins after this one.')}" if stopping else text
    text = tr(
        "{host} ({number} of {count}): {step}",
        host=run.current,
        number=run.hosts.index(run.current) + 1,
        count=len(run.hosts),
        step=phase_word(run.progress[run.current].phase),
    )
    if stopping:
        text += ". " + tr("No further server begins after this one.")
    return text
