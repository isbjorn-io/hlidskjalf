# SPDX-License-Identifier: GPL-3.0-only
"""The main window: connects the pages with the core."""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import shiboken6
from hlidskjalf_core import credentials, inventory, sshconfig, workspace
from hlidskjalf_core.change import protocol, workarounds
from hlidskjalf_core.change.models import Plan
from hlidskjalf_core.cluster import clusters, connection, kubeconfig
from hlidskjalf_core.cluster import owners as owner_tools
from hlidskjalf_core.cluster import service as cluster_service
from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.cluster.models import Owner
from hlidskjalf_core.collect import service
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.cve.overview import Entry as CveEntry
from hlidskjalf_core.cve.workarounds import blocks as blocked_modules
from hlidskjalf_core.direct import plan as direct_plans
from hlidskjalf_core.direct import run as direct_run
from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.gitops import plan as merge_plans
from hlidskjalf_core.gitops import run as merge_run
from hlidskjalf_core.llm import ask as llm_ask
from hlidskjalf_core.llm import tasks as llm_tasks
from hlidskjalf_core.nodes import left
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.secrets import SecretServiceStore, SecretStore, missing
from hlidskjalf_core.workspace import LlmSettings, Workspace
from PySide6.QtCore import QFile, QFileSystemWatcher, Qt, QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.background import Background
from hlidskjalf.changer import Board, Changer, Request, Run, blocked
from hlidskjalf.changes import RunBar, run_title
from hlidskjalf.clusters import (
    AddClusterDialog,
    AllowDialog,
    NodeServersDialog,
    default_kubeconfig,
)
from hlidskjalf.collector import Collector
from hlidskjalf.dialogs import (
    AddHostDialog,
    ApprovalDialog,
    CredentialsDialog,
    DeleteWorkspaceDialog,
    NewWorkspaceDialog,
    PlanDialog,
    SettingsDialog,
    SshImportDialog,
    import_summary,
)
from hlidskjalf.drafts import DraftDialog
from hlidskjalf.i18n import current_language, explain, say, tr
from hlidskjalf.merges import MergeDialog, direct_rows, merge_rows
from hlidskjalf.pages import StartPage, WorkspacePage

# Editors often write a file in several steps. Wait until they are finished.
RELOAD_DELAY_MS = 300
MINUTE_MS = 60_000


class MainWindow(QMainWindow):
    def __init__(
        self, registry: Registry | None = None, secrets: SecretStore | None = None
    ) -> None:
        super().__init__()
        self.registry = Registry() if registry is None else registry
        self.secrets = SecretServiceStore() if secrets is None else secrets
        self.workspace: Workspace | None = None
        self._credentials_dialog: CredentialsDialog | None = None
        self.background = Background(self)
        self._reading = Background(self)  # the log, which must not block changes of the inventory
        # Changes in clusters wait for the rollout, for minutes. Nothing else waits for them.
        self._direct = Background(self)
        self._direct_cancel = threading.Event()
        self._llm = Background(self)
        self.collector = Collector(self.registry, self.secrets, self)
        self.changer = Changer(self.registry, self.secrets, self)
        self._minutes_left = 0
        self._clock = QTimer(self, interval=MINUTE_MS)
        self._clock.timeout.connect(self._minute_passed)

        self.start = StartPage()
        self.start.create_requested.connect(self._ask_create)
        self.start.choose_requested.connect(self._ask_open)
        self.start.open_requested.connect(self.open_workspace)
        self.start.forget_requested.connect(self._forget)
        self.page = WorkspacePage()
        self.page.back_requested.connect(self._leave)
        self.page.add_requested.connect(self._ask_add)
        self.page.ssh_import_requested.connect(self._ask_ssh_import)
        self.page.file_import_requested.connect(self._ask_file_import)
        self.page.folder_import_requested.connect(self._ask_folder_import)
        self.page.remove_requested.connect(self._ask_remove)
        self.page.delete_requested.connect(self._ask_delete)
        self.page.refresh_requested.connect(self.refresh)
        self.page.cancel_requested.connect(self.collector.cancel)
        self.page.credentials_requested.connect(self._ask_credentials)
        clusters = self.page.clusters
        clusters.add_requested.connect(self._ask_add_cluster)
        clusters.remove_requested.connect(self._ask_remove_cluster)
        clusters.allow_requested.connect(self._ask_allow)
        clusters.merge_requested.connect(self.ask_merge)
        clusters.helm_requested.connect(self.allow_helm)
        clusters.nodes_requested.connect(self._ask_nodes)
        self.collector.merges_changed.connect(self._refresh_merges)
        self._merge_dialog: MergeDialog | None = None
        self.collector.cluster_arrived.connect(clusters.show_state)
        self.collector.clusters_failed.connect(self._clusters_failed)
        self.background.busy_changed.connect(self.page.set_busy)
        self.collector.running_changed.connect(self.page.set_collecting)
        self.collector.state_arrived.connect(self.page.show_state)
        self.collector.failed.connect(self._refresh_failed)
        self.collector.report_arrived.connect(self.page.show_report)
        self.collector.cluster_report_arrived.connect(self.page.clusters.show_report)
        self.collector.check_failed.connect(self._check_failed)
        self.page.check_requested.connect(self.check)
        self.page.settings_requested.connect(self._ask_settings)
        self.page.report_requested.connect(self.ask_report)
        self.page.terminal_requested.connect(self.open_terminal)
        self.page.exposed_changed.connect(self.set_exposed)
        self.page.plan_requested.connect(self._ask_plan)
        self.page.protocol.server_requested.connect(self._load_server)
        self.page.protocol.classify_requested.connect(self.classify_failure)
        self.page.cves.explain_requested.connect(self.explain_cve)
        plans = self.page.plans
        plans.check_requested.connect(lambda hosts: self.changer.check(self.workspace, hosts))
        plans.cancel_requested.connect(lambda: self.changer.cancel(self.workspace))
        plans.discard_requested.connect(lambda host: self.changer.discard(self.workspace, host))
        plans.move_requested.connect(
            lambda host, step: self.changer.move(self.workspace, host, step)
        )
        plans.approve_requested.connect(self.approve)
        self.runs = RunBar()
        self.runs.open_requested.connect(self._show_run)
        self.runs.stop_requested.connect(self.changer.stop)
        self.runs.dismiss_requested.connect(self.changer.dismiss)
        self.runs.look_requested.connect(lambda found: self.changer.load(found, resume=True))
        self.changer.changed.connect(self._show_changes)
        self.changer.finished.connect(self._change_ended)
        self.pages = QStackedWidget()
        self.pages.addWidget(self.start)
        self.pages.addWidget(self.page)
        middle = QWidget()
        layout = QVBoxLayout(middle)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.runs)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(middle)
        self.resize(1200, 800)

        self._watcher = QFileSystemWatcher(self)
        self._reload_timer = QTimer(self, singleShot=True, interval=RELOAD_DELAY_MS)
        self._reload_timer.timeout.connect(self.reload)
        self._watcher.fileChanged.connect(lambda _: self._reload_timer.start())
        self._watcher.directoryChanged.connect(lambda _: self._reload_timer.start())
        self.close_workspace()

    # --- opening and closing ------------------------------------------------

    def _leave(self) -> None:
        if self._may_close_terminals():
            self.close_workspace()

    def _may_close_terminals(self) -> bool:
        running = self.page.running_terminals()
        return not running or self.page.confirm_closing(running)

    def close_workspace(self) -> None:
        self.collector.cancel()
        self.page.close_terminals()
        self._clock.stop()
        self.workspace = None
        self._reload_timer.stop()
        self._watch()
        self.setWindowTitle("Hlidskjalf")
        self.pages.setCurrentWidget(self.start)
        try:
            self.start.show_entries(self.registry.entries())
        except HlidError as exc:
            self.start.show_entries([])
            self.show_error(exc)

    def open_workspace(self, root: Path) -> None:
        try:
            self._enter(self.registry.open(root))
        except HlidError as exc:
            self.show_error(exc)

    def create_workspace(self, root: Path, name: str, *, production: bool) -> None:
        try:
            self._enter(self.registry.create(root, name, production=production))
        except HlidError as exc:
            self.show_error(exc)

    def _enter(self, opened: Workspace) -> None:
        with self.registry.database(opened) as database:
            database.purge(opened.config.retention_days)
        self.collector.cancel()
        self.workspace = opened
        self.page.clear()
        self._show_workspace()
        self.pages.setCurrentWidget(self.page)
        self._load_states()
        self._refresh_hosts()
        self._refresh_clusters()
        self._show_changes(opened.id)
        self.changer.load(opened, resume=True)
        self._load_records()
        self._clock.start()
        self.refresh(automatic=True)

    def _show_workspace(self) -> None:
        name = self.workspace.config.name
        marker = f" [{tr('PRODUCTION')}]" if self.workspace.config.production else ""
        self.setWindowTitle(f"{name}{marker} – Hlidskjalf")
        self.page.show_workspace(self.workspace)

    def _forget(self, root: Path) -> None:
        try:
            self.registry.forget(root)
        except HlidError as exc:
            self.show_error(exc)
        self.close_workspace()

    # --- querying servers ---------------------------------------------------

    def refresh(self, *, automatic: bool = False) -> None:
        """Ask all servers now. The next automatic round follows after the interval."""
        self._minutes_left = self.workspace.config.interval_minutes
        self.page.show_refresh_problem("")
        self.collector.start(self.workspace, automatic=automatic)

    def check(self) -> None:
        """Match vulnerabilities now. This may download data and images."""
        self.page.show_refresh_problem("")
        self.collector.check(self.workspace)

    def _check_failed(self, error: Exception) -> None:
        self.page.show_refresh_problem(
            tr("Vulnerabilities could not be checked.") + "\n" + explain(error)
        )

    def _minute_passed(self) -> None:
        self._minutes_left -= 1
        self.page.show_ratings()
        if self._minutes_left <= 0 and not self.collector.running:
            self.refresh(automatic=True)

    def _refresh_failed(self, error: Exception) -> None:
        # No message box: this also happens while nobody is watching.
        self.page.show_refresh_problem(
            tr("The servers could not be queried.") + "\n" + explain(error)
        )

    def _load_states(self) -> None:
        current = self.workspace

        def work() -> tuple[dict[str, service.State], dict[str, Report]]:
            hosts = [host.name for host in inventory.read_hosts(current)]
            with self.registry.database(current) as database:
                return service.states(database, hosts), cve.reports(database, hosts)

        # An unreadable inventory is already reported when the list is loaded.
        self._run(work, lambda known: self.page.show_older(*known), lambda _: None)

    # --- changes --------------------------------------------------------------

    def resume_changes(self) -> None:
        """Find out in all workspaces what became of changes when the app was closed."""
        try:
            entries = self.registry.entries()
        except HlidError:
            return  # the start page shows it already
        for entry in entries:
            if entry.workspace:
                self.changer.load(entry.workspace, resume=True)

    def _ask_plan(self, entry: CveEntry | None) -> None:
        hosts = [host.name for host in self.page.hosts]
        blocks: dict[str, dict[str, list[str]]] = {}
        unblocks: dict[str, list[str]] = {}
        try:
            for host in hosts:
                offered = workarounds.offers(self.workspace, self.page.reports.get(host))
                for module, cves in offered.items():
                    blocks.setdefault(module, {})[host] = cves
        except HlidError as exc:
            self.show_error(exc)
            return
        for host in hosts:
            state = self.page.states.get(host)
            for name, found in blocked_modules(state.snapshot if state else None).items():
                if found.own:
                    unblocks.setdefault(name, []).append(host)
        packages: dict[str, set[str]] = {}
        chosen = [self.page.selected()]
        if entry:
            own = [(host, found) for host, found in entry.where if not found.image]
            chosen = [host for host, _ in own]
            for host, found in own:
                # A new kernel is a new package, so the installed one is not updated.
                if found.fixed and not found.package.startswith(("linux", "kernel")):
                    packages.setdefault(host, set()).update(found.packages)
        dialog = PlanDialog(
            hosts,
            chosen,
            packages=packages,
            blocks=blocks,
            unblocks=unblocks,
            cve=entry.finding.id if entry else "",
            unfixed=bool(entry) and not any(found.fixed for _, found in entry.where),
            parent=self,
        )
        if dialog.exec():
            self.plan(dialog.hosts(), dialog.request())

    def plan(self, hosts: list[str], request: Request) -> None:
        self.page.tabs.setCurrentWidget(self.page.plans)
        self.changer.plan(self.workspace, hosts, request)

    def approve(self) -> None:
        """Ask for the approval, after another look at servers whose checks are old."""
        current = self.workspace
        board = self.changer.board(current)
        hosts = board.chosen()
        if old := board.outdated(hosts):

            def checked() -> None:
                # Only if everything was looked at, and the user is still there.
                here = self.workspace and self.workspace.id == current.id
                if here and not board.outdated(hosts) and hosts == board.chosen():
                    self._ask_approval(board, hosts)

            self.changer.check(current, old, checked)
        else:
            self._ask_approval(board, hosts)

    def _ask_approval(self, board: Board, hosts: list[str]) -> None:
        if not hosts or blocked(board, hosts) or board.running or board.working:
            return
        checks = {host: board.preflight(host) for host in hosts}
        plans = [board.plans[host] for host in hosts]
        dialog = ApprovalDialog(self.workspace, plans, checks, board.reboots, self)
        if not dialog.exec():
            return
        if board.outdated(hosts, dt.timedelta()):
            self.show_message(
                tr("Approve change"),
                tr("The checks are more than 15 minutes old by now. Please approve again."),
            )
            return
        self.changer.start(self.workspace, hosts, dialog.typed_name(), dialog.removals())

    def _show_changes(self, workspace_id: str) -> None:
        self.runs.show_runs(self.changer.runs)
        if self.workspace and self.workspace.id == workspace_id:
            self.page.show_board(self.changer.board(self.workspace))

    def _show_run(self, run: Run) -> None:
        if not self.workspace or self.workspace.id != run.workspace.id:
            if not self._may_close_terminals():
                return
            self.open_workspace(run.workspace.root)
        self.page.tabs.setCurrentWidget(self.page.plans)

    def _change_ended(self, run: Run) -> None:
        if self.workspace and self.workspace.id == run.workspace.id:
            self._refresh_merges()
            self._load_records()
            # A round that is under way may still have seen the state before.
            self.collector.cancel()
            self.refresh(automatic=True)

    def _load_records(self) -> None:
        current = self.workspace

        def work() -> list[protocol.Record]:
            with self.registry.database(current) as database:
                return protocol.records(database)

        self._run(work, self.page.protocol.show_records, background=self._reading)

    def _load_server(self, server: protocol.ServerRecord) -> None:
        current = self.workspace

        def work() -> tuple[Plan | None, str]:
            with self.registry.database(current) as database:
                return server.load_plan(database), server.output(database)

        def done(found: tuple[Plan | None, str]) -> None:
            self.page.protocol.show_server(server, *found)

        self._run(work, done, background=self._reading)

    # --- terminal and settings ----------------------------------------------

    def open_terminal(self, name: str) -> None:
        current = self.workspace

        def done(command: list[str]) -> None:
            # Loads the web engine, which not everybody needs.
            from hlidskjalf.terminal import TerminalView

            self.page.add_terminal(name, TerminalView(command, current.root))

        self._run(lambda: inventory.ssh_command(current, name), done)

    def set_exposed(self, name: str, exposed: bool) -> None:
        current = self.workspace

        def failed(error: Exception) -> None:
            self._refresh_hosts()  # puts the check mark back
            self.show_error(error)

        self._run(
            lambda: inventory.set_exposed(current, name, exposed),
            lambda _: self._refresh_hosts(),
            failed,
        )

    def ask_report(self) -> QDialog:
        # Loads the web engine, which not everybody needs.
        from hlidskjalf.reports import ReportDialog

        dialog = ReportDialog(self.registry, self.workspace, self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.draft_requested.connect(lambda: self.draft_summary(dialog))
        dialog.open()
        dialog.make_report()
        return dialog

    def _ask_settings(self) -> None:
        dialog = SettingsDialog(self.workspace, self)
        dialog.test_requested.connect(lambda settings: self.test_llm(dialog, settings))
        if dialog.exec():
            self.save_settings(dialog.settings())

    def test_llm(self, dialog: SettingsDialog, settings: LlmSettings) -> None:
        """Runs beside everything else: an LLM may take its time."""
        current, store = self.workspace, self.secrets
        dialog.llm_test.setEnabled(False)
        dialog.llm_result.setText(tr("Asking the LLM…"))

        def alive() -> bool:
            return shiboken6.isValid(dialog)

        self._llm.run(
            lambda: llm_ask.test(settings, llm_ask.token(current, store)),
            lambda text: alive() and dialog.show_test(say(text), True),
            lambda error: alive() and dialog.show_test(explain(error), False),
        )

    # --- the LLM --------------------------------------------------------------------

    def ask_llm(
        self,
        title: str,
        task: str,
        messages: list[dict[str, str]],
        *,
        shape: Callable[[str], str] = lambda text: text,
        take_over: Callable[[str], None] | None = None,
    ) -> DraftDialog:
        """Shows the answer as a draft. It changes nothing unless the user takes it over."""
        current, store, registry = self.workspace, self.secrets, self.registry
        dialog = DraftDialog(title, self, take_over=take_over is not None)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        if take_over:
            dialog.taken.connect(take_over)
        dialog.open()

        def work() -> str:
            with registry.database(current) as database:
                return llm_ask.ask(current, database, store, task, messages)

        def alive() -> bool:
            return shiboken6.isValid(dialog)

        self._llm.run(
            work,
            lambda text: alive() and dialog.show_draft(shape(text), current.config.llm.model),
            lambda error: alive() and dialog.show_problem(explain(error)),
        )
        return dialog

    def explain_cve(self, entry: CveEntry | None) -> DraftDialog | None:
        if entry is None:
            return None
        messages = llm_tasks.explain_cve(entry, current_language())
        return self.ask_llm(entry.finding.id, "cve", messages)

    def classify_failure(self, server: protocol.ServerRecord | None) -> DraftDialog | None:
        if server is None:
            return None
        current, registry = self.workspace, self.registry
        names = self._place_names()

        def shape(answer: str) -> str:
            draft = llm_tasks.category(answer)
            word = say(llm_tasks.CATEGORIES[draft.category])
            return f"{tr('Category: {category}', category=word)}\n\n{draft.text}"

        def work() -> str:
            with registry.database(current) as database:
                return server.output(database)

        def ask(output: str) -> None:
            messages = llm_tasks.classify_failure(
                server.state, server.reason, output, names, current_language()
            )
            title = tr("Failed update on {server}", server=server.host)
            self.ask_llm(title, "failure", messages, shape=shape)

        self._run(work, ask, background=self._reading)
        return None

    def draft_summary(self, dialog: QDialog) -> DraftDialog | None:
        report = getattr(dialog, "report", None)
        if report is None:
            return None
        messages = llm_tasks.draft_summary(report, dialog.language.currentData())
        return self.ask_llm(
            tr("Summary for the report"), "report", messages, take_over=dialog.take_over
        )

    def _place_names(self) -> list[str]:
        """Taken out of everything that goes to the LLM."""
        names = [self.workspace.config.name]
        for host in self.page.hosts:
            names += [host.name, host.address]
        for cluster in self.page.clusters.clusters:
            names.append(cluster.name)
        return [name for name in names if name]

    def save_settings(self, settings: dict[str, Any]) -> None:
        current = self.workspace

        def done(changed: Workspace) -> None:
            self.workspace = changed
            # A shorter interval counts from now on, not only after the next round.
            self._minutes_left = min(self._minutes_left, changed.config.interval_minutes)
            self._show_workspace()

        self._run(lambda: workspace.save_settings(current, **settings), done)

    # --- credentials --------------------------------------------------------

    def _ask_credentials(self) -> None:
        dialog = CredentialsDialog(self.page.hosts, self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.save_requested.connect(self.save_credential)
        dialog.remove_requested.connect(self.remove_credential)
        self._credentials_dialog = dialog
        dialog.destroyed.connect(self._credentials_closed)
        self._show_credentials()
        dialog.open()

    def _credentials_closed(self) -> None:
        self._credentials_dialog = None

    def _show_credentials(self) -> None:
        current = self.workspace

        def done(absent: list[str]) -> None:
            if self._credentials_dialog:
                self._credentials_dialog.show_entries(current.config.secrets, absent)

        self._run(lambda: missing(current, self.secrets), done)

    def save_credential(self, name: str, value: str) -> None:
        current = self.workspace
        self._run(
            lambda: credentials.save(current, self.secrets, name, value), self._credentials_changed
        )

    def remove_credential(self, name: str) -> None:
        current = self.workspace
        self._run(
            lambda: credentials.remove(current, self.secrets, name), self._credentials_changed
        )

    def _credentials_changed(self, changed: Workspace) -> None:
        self.workspace = changed
        self._show_credentials()

    # --- following changes made by hand -------------------------------------

    def _watch(self) -> None:
        if old := self._watcher.files() + self._watcher.directories():
            self._watcher.removePaths(old)
        if self.workspace:
            root = self.workspace.root
            paths = [root, root / workspace.WORKSPACE_FILE, root / clusters.CLUSTERS_FILE]
            paths.append(self.workspace.inventory_dir)
            paths += self.workspace.inventory_dir.rglob("*")
            self._watcher.addPaths([str(path) for path in paths if path.exists()])

    def reload(self) -> None:
        """Read everything again after a file changed on disk."""
        if not self.workspace:
            return
        try:
            loaded = workspace.load(self.workspace.root)
        except HlidError as exc:
            self._watch()
            self.page.show_problem(explain(exc))
            return
        if loaded.id != self.workspace.id:
            # Data and credentials belong to the id. Start over instead of mixing them.
            self.open_workspace(loaded.root)
            return
        self.workspace = loaded
        self._show_workspace()
        self._refresh_hosts()
        self._refresh_clusters()

    def _refresh_hosts(self) -> None:
        self._watch()
        current = self.workspace
        self._run(
            lambda: inventory.read_hosts(current), self.page.show_hosts, self._inventory_failed
        )

    def _inventory_failed(self, error: Exception) -> None:
        self.page.show_problem(
            tr("The inventory could not be read. The list may be outdated.") + "\n" + explain(error)
        )

    def _run(
        self,
        work: Callable[[], Any],
        done: Callable[[Any], None],
        failed: Callable[[Exception], None] | None = None,
        background: Background | None = None,
    ) -> None:
        """Run work for the open workspace and drop the result if another one is open by then."""
        started_for = self.workspace.root
        failed = failed or self.show_error

        def if_current(callback: Callable[[Any], None]) -> Callable[[Any], None]:
            def call(value: Any) -> None:
                if self.workspace and self.workspace.root == started_for:
                    callback(value)

            return call

        (background or self.background).run(work, if_current(done), if_current(failed))

    # --- clusters -----------------------------------------------------------

    def _refresh_clusters(self) -> None:
        current = self.workspace

        def work() -> tuple[list[Cluster], dict[str, cluster_service.State], dict[str, Report]]:
            listed = clusters.load(current)
            names = [cluster.name for cluster in listed]
            with self.registry.database(current) as database:
                states = cluster_service.states(database, listed)
                return listed, states, cve.reports(database, names, cve.CLUSTER_CVES)

        def done(
            found: tuple[list[Cluster], dict[str, cluster_service.State], dict[str, Report]],
        ) -> None:
            self.page.show_clusters(*found)
            self._refresh_merges()

        self._run(work, done, self._clusters_failed)

    # --- merge requests -------------------------------------------------------

    def _refresh_merges(self) -> None:
        current = self.workspace

        def work() -> tuple[list[tuple[str, tuple[str, ...]]], list[Any]]:
            with self.registry.database(current) as database:
                cordoned = left.cordoned(current, database)
                found = merge_run.records(database)
                known = {
                    e.approval.plan: merge_plans.load(database, e.approval.plan) for e in found
                }
                made = direct_run.records(database)
                done = {e.approval.plan: direct_plans.load(database, e.approval.plan) for e in made}
            listed = {name: plan for name, plan in known.items() if plan}
            changed = {name: plan for name, plan in done.items() if plan}
            rows = [
                *zip(
                    [e for e in found if e.approval.plan in listed],
                    merge_rows(found, listed),
                    strict=True,
                ),
                *zip(
                    [e for e in made if e.approval.plan in changed],
                    direct_rows(made, changed),
                    strict=True,
                ),
            ]
            rows.sort(key=lambda pair: pair[0].approval.approved_at, reverse=True)
            return [(entry.approval.cluster, row) for entry, row in rows], cordoned

        def done(found: tuple[list[tuple[str, tuple[str, ...]]], list[Any]]) -> None:
            self.page.clusters.show_merges(found[0])
            self.page.clusters.show_cordoned(found[1])

        self._run(work, done, lambda _: None)

    def ask_merge(self, cluster: str, app: str) -> MergeDialog | None:
        """Plan a new image for an application: by merge request if it comes from Git,
        otherwise directly in the cluster."""
        state = self.page.clusters.states.get(cluster)
        if state is None:
            return None
        snapshot = state.snapshot
        images = {
            image.name: merge_plans.suggested_tag(snapshot.merge_requests, app, image.name)
            for image in snapshot.images or ()
            if app in image.apps and not image.problem
        }
        config = self.workspace.config
        production = config.name if config.production else ""
        owner = (snapshot.owners or {}).get(app) or Owner()
        if owner.tool in (owner_tools.ARGO, owner_tools.FLUX):
            dialog = MergeDialog(cluster, app, images, production, self)
            dialog.plan_requested.connect(
                lambda image, tag, _: self._plan_merge(dialog, cluster, app, image, tag)
            )
            dialog.check_requested.connect(lambda: self._check_merge(dialog))
            dialog.approve_requested.connect(lambda typed: self._approve_merge(dialog, typed))
        else:
            dialog = self._direct_dialog(cluster, app, images, production, owner)
        dialog.finished.connect(dialog.deleteLater)
        self._merge_dialog = dialog
        dialog.show()
        return dialog

    # --- changes directly in a cluster ----------------------------------------

    def allow_helm(self, cluster: str, allowed: bool) -> None:
        try:
            clusters.allow_helm(self.workspace, cluster, allowed)
        except HlidError as exc:
            self.show_error(exc)
        self._refresh_clusters()

    def _direct_dialog(
        self, cluster: str, app: str, images: dict[str, str], production: str, owner: Owner
    ) -> MergeDialog:
        helm = owner.tool == owner_tools.HELM
        source = ""
        if helm:
            with self.registry.database(self.workspace) as database:
                source = direct_plans.last_source(database, cluster, owner.name)
        dialog = MergeDialog(
            cluster,
            app,
            images,
            production,
            self,
            way="helm" if helm else "kubectl",
            release=owner.name,
            source=source,
        )
        dialog.plan_requested.connect(
            lambda image, tag, source: self._plan_direct(dialog, cluster, app, image, tag, source)
        )
        dialog.check_requested.connect(lambda: self._check_direct(dialog))
        dialog.approve_requested.connect(lambda typed: self._approve_direct(dialog, typed))
        dialog.stop_requested.connect(self._direct_cancel.set)
        return dialog

    def _plan_direct(
        self, dialog: MergeDialog, cluster: str, app: str, image: str, tag: str, source: str
    ) -> None:
        current = self.workspace
        trust = self.registry.trust(current)
        examine = merge_plans.examiner(
            self.registry.cache,
            self.registry.files(current),
            credentials.logins(current, self.secrets),
        )

        def work() -> tuple[Any, Any]:
            with self.registry.database(current) as database:
                plan = direct_plans.make(
                    current,
                    database,
                    trust,
                    cluster=cluster,
                    app=app,
                    image=image,
                    tag=tag if image else "",
                    version="" if image else tag,
                    source=source,
                    examine=examine,
                )
                checked = None
                if plan.executable:
                    checked = direct_run.preflight(current, database, trust, plan)
                return plan, checked

        dialog.show_busy(True, tr("Planning, the cluster works out the change in a dry run…"))
        self._run(
            work,
            lambda found: _alive(dialog) and dialog.show_plan(*found),
            lambda e: _alive(dialog) and dialog.show_problem(e),
        )

    def _check_direct(self, dialog: MergeDialog) -> None:
        current, plan = self.workspace, dialog.plan
        if plan is None:
            return
        trust = self.registry.trust(current)

        def work() -> Any:
            with self.registry.database(current) as database:
                return direct_run.preflight(current, database, trust, plan)

        dialog.show_busy(True, tr("Checking…"))
        self._run(
            work,
            lambda checked: _alive(dialog) and dialog.show_plan(plan, checked),
            lambda e: _alive(dialog) and dialog.show_problem(e),
        )

    def _approve_direct(self, dialog: MergeDialog, typed: str) -> None:
        current, shown = self.workspace, dialog.preflight
        if shown is None:
            return
        trust = self.registry.trust(current)
        with self.registry.database(current) as database:
            try:
                approval = direct_run.approve(current, database, shown, typed_name=typed)
            except HlidError as exc:
                dialog.show_problem(exc)
                return
        self._direct_cancel.clear()
        cancel = self._direct_cancel

        def work() -> Any:
            with self.registry.database(current) as database:
                return direct_run.carry_out(current, database, trust, approval.id, cancel)

        def done(end: Any) -> None:
            if _alive(dialog):
                dialog.show_finished(end)
            self._refresh_merges()

        def failed(error: Exception) -> None:
            if _alive(dialog):
                dialog.show_problem(error)
            self._refresh_merges()

        dialog.show_running()
        self._run(work, done, failed, background=self._direct)
        self._refresh_merges()

    def _plan_merge(
        self, dialog: MergeDialog, cluster: str, app: str, image: str, tag: str
    ) -> None:
        current = self.workspace
        access = credentials.gitlab_access(current, self.secrets)
        examine = merge_plans.examiner(
            self.registry.cache,
            self.registry.files(current),
            credentials.logins(current, self.secrets),
        )

        def work() -> tuple[Any, Any]:
            with self.registry.database(current) as database:
                plan = merge_plans.make(
                    current,
                    database,
                    cluster=cluster,
                    app=app,
                    image=image,
                    tag=tag,
                    gitlab_access=access,
                    examine=examine,
                )
                checked = (
                    merge_run.preflight(current, database, plan, access)
                    if plan.executable
                    else None
                )
                return plan, checked

        dialog.show_busy(True, tr("Planning, the new image is examined…"))
        self._run(
            work,
            lambda found: _alive(dialog) and dialog.show_plan(*found),
            lambda e: _alive(dialog) and dialog.show_problem(e),
        )

    def _check_merge(self, dialog: MergeDialog) -> None:
        current, plan = self.workspace, dialog.plan
        if plan is None:
            return
        access = credentials.gitlab_access(current, self.secrets)

        def work() -> Any:
            with self.registry.database(current) as database:
                return merge_run.preflight(current, database, plan, access)

        dialog.show_busy(True, tr("Checking…"))
        self._run(
            work,
            lambda checked: _alive(dialog) and dialog.show_plan(plan, checked),
            lambda e: _alive(dialog) and dialog.show_problem(e),
        )

    def _approve_merge(self, dialog: MergeDialog, typed: str) -> None:
        current, shown = self.workspace, dialog.preflight
        if shown is None:
            return
        access = credentials.gitlab_access(current, self.secrets)

        def work() -> Any:
            with self.registry.database(current) as database:
                approval = merge_run.approve(current, database, shown, typed_name=typed)
                return merge_run.carry_out(current, database, approval.id, access)

        def done(opened: Any) -> None:
            if _alive(dialog):
                dialog.show_opened(opened)
            self._refresh_merges()

        def failed(error: Exception) -> None:
            if _alive(dialog):
                dialog.show_problem(error)
            self._refresh_merges()

        dialog.show_busy(True, tr("Opening the merge request…"))
        self._run(work, done, failed)

    def _clusters_failed(self, error: Exception) -> None:
        self.page.clusters.show_problem(
            tr("The clusters could not be read.") + "\n" + explain(error)
        )

    def _ask_add_cluster(self) -> None:
        dialog = AddClusterDialog({c.name for c in self.page.clusters.clusters}, self)
        dialog.path_changed.connect(lambda path: self._show_contexts(dialog, path))
        dialog.start(default_kubeconfig())
        if dialog.exec():
            self.add_cluster(dialog.name.text().strip(), dialog.path(), dialog.context())

    def _show_contexts(self, dialog: AddClusterDialog, path: str) -> None:
        current = self.workspace

        def show(found: list[Context] | Exception) -> None:
            if shiboken6.isValid(dialog):
                dialog.show_contexts(path, found)

        self._run(lambda: kubeconfig.contexts(clusters.path_of(current, path)), show, show)

    def add_cluster(self, name: str, path: str, context: Context) -> None:
        """Add a cluster. The user has agreed to its login program before."""
        current = self.workspace
        trust = self.registry.trust(current)

        def work() -> connection.Connection:
            trust.add(context)
            found = connection.add(current, name, path, context.name, trust)
            self._ask_one(current, name)
            return found

        def done(found: connection.Connection) -> None:
            self._refresh_clusters()
            if found.gaps:
                self.show_message(
                    tr("Add cluster"),
                    tr("{name} was added, but not everything can be checked.", name=name),
                    "\n".join(say(gap) for gap in found.gaps),
                )

        self._run(work, done)

    def _ask_one(self, current: Workspace, name: str) -> None:
        cluster = next(entry for entry in clusters.load(current) if entry.name == name)
        with self.registry.database(current) as database:
            trust = self.registry.trust(current)
            gitlab = credentials.gitlab_access(current, self.secrets)
            cluster_service.refresh_one(current, database, cluster, trust, gitlab=gitlab)

    def _ask_allow(self, cluster: Cluster) -> None:
        """The login program of a known cluster is new, or on this computer for the first time."""
        current = self.workspace

        def done(context: Context) -> None:
            if AllowDialog(cluster.name, context, self).exec():
                self.allow(cluster, context)

        self._run(lambda: clusters.context_of(current, cluster), done)

    def allow(self, cluster: Cluster, context: Context) -> None:
        current = self.workspace

        def work() -> None:
            self.registry.trust(current).add(context)
            self._ask_one(current, cluster.name)

        self._run(work, lambda _: self._refresh_clusters())

    def _ask_remove_cluster(self, name: str) -> None:
        question = tr("Remove {name} from the list? The cluster itself is not changed.", name=name)
        answer = QMessageBox.question(self, tr("Remove cluster"), question)
        if answer == QMessageBox.StandardButton.Yes:
            self.remove_cluster(name)

    def remove_cluster(self, name: str) -> None:
        current = self.workspace
        self._run(lambda: clusters.remove(current, name), lambda _: self._refresh_clusters())

    # --- changing servers ---------------------------------------------------

    def add_host(self, host: inventory.Host) -> None:
        current = self.workspace
        self._run(lambda: inventory.add_host(current, host), lambda _: self._refresh_hosts())

    def remove_host(self, name: str) -> None:
        current = self.workspace
        self._run(lambda: inventory.remove_host(current, name), lambda _: self._refresh_hosts())

    def add_hosts(self, hosts: list[inventory.Host]) -> None:
        current = self.workspace
        self._run(lambda: inventory.add_hosts(current, hosts), self._imported)

    def _ask_nodes(self, name: str) -> None:
        state = self.page.clusters.states.get(name)
        if not state or not state.snapshot.nodes:
            return
        dialog = NodeServersDialog(name, state.snapshot.nodes, self.page.hosts, self)
        if dialog.exec():
            self.add_hosts(dialog.hosts())

    def import_ssh(self, aliases: list[str]) -> None:
        current = self.workspace
        self._run(lambda: inventory.add_ssh_aliases(current, aliases), self._imported)

    def import_inventory(self, source: Path) -> None:
        current = self.workspace
        self._run(lambda: inventory.import_inventory(current, source), self._imported)

    def _imported(self, result: inventory.ImportResult) -> None:
        self._refresh_hosts()
        text, details = import_summary(result)
        self.show_message(tr("Import finished"), text, details)

    # --- deleting -----------------------------------------------------------

    def delete_workspace(self, *, trash_folder: bool) -> None:
        current = self.workspace
        self.collector.stop()
        self._reading.wait()

        def done(problem: Exception | None) -> None:
            messages = []
            if problem:
                messages.append(
                    tr(
                        "The workspace was deleted, but entries may be left in the keyring. "
                        "{reason}",
                        reason=explain(problem),
                    )
                )
            self._watcher.removePaths(self._watcher.files() + self._watcher.directories())
            if trash_folder and not QFile.moveToTrash(str(current.root)):
                messages.append(
                    tr(
                        "The workspace was deleted, but {path} could not be moved to the trash.",
                        path=current.root,
                    )
                )
            self.changer.forget(current)
            self.close_workspace()
            if messages:
                self.show_message(tr("Delete workspace"), "\n\n".join(messages))

        self._run(lambda: self.registry.delete(current, self.secrets), done)

    # --- dialogs ------------------------------------------------------------

    def _ask_create(self) -> None:
        dialog = NewWorkspaceDialog(self)
        if dialog.exec():
            self.create_workspace(
                dialog.path(), dialog.name.text(), production=dialog.production.isChecked()
            )

    def _ask_open(self) -> None:
        if path := QFileDialog.getExistingDirectory(self, tr("Choose folder")):
            self.open_workspace(Path(path))

    def _ask_add(self) -> None:
        dialog = AddHostDialog(self)
        if dialog.exec():
            self.add_host(dialog.host())

    def _ask_ssh_import(self) -> None:
        found = sshconfig.aliases()
        if not found:
            self.show_message(
                tr("Import from SSH configuration"),
                tr("No servers were found in {path}.", path=sshconfig.default_path()),
            )
            return
        dialog = SshImportDialog(found, {host.name for host in self.page.hosts}, self)
        if dialog.exec():
            self.import_ssh(dialog.selected())

    def _ask_file_import(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Choose Ansible inventory"))
        if path:
            self.import_inventory(Path(path))

    def _ask_folder_import(self) -> None:
        if path := QFileDialog.getExistingDirectory(self, tr("Choose Ansible inventory")):
            self.import_inventory(Path(path))

    def _ask_remove(self, name: str) -> None:
        question = tr(
            "Remove {host} from the inventory? The server itself is not changed.", host=name
        )
        answer = QMessageBox.question(self, tr("Remove server"), question)
        if answer == QMessageBox.StandardButton.Yes:
            self.remove_host(name)

    def _ask_delete(self) -> None:
        if self.changer.busy(self.workspace):
            self.show_message(
                tr("Delete workspace"),
                tr("A plan or a change is being worked on in this workspace. Please wait."),
            )
            return
        dialog = DeleteWorkspaceDialog(self.workspace, self)
        if dialog.exec():
            self.delete_workspace(trash_folder=dialog.trash_folder.isChecked())

    # --- messages -----------------------------------------------------------

    def show_error(self, error: Exception) -> None:
        self.show_message("Hlidskjalf", explain(error), icon=QMessageBox.Icon.Warning)

    def show_message(
        self,
        title: str,
        text: str,
        details: str = "",
        icon: QMessageBox.Icon = QMessageBox.Icon.Information,
    ) -> None:
        box = QMessageBox(icon, title, text, QMessageBox.StandardButton.Ok, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setInformativeText(details)
        box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        box.open()

    def closeEvent(self, event: QCloseEvent) -> None:
        if not self._may_close_terminals():
            event.ignore()
            return
        names = [run_title(run) for run in self.changer.runs if not (run.finished or run.resumed)]
        if names and not self._confirm_leaving(names):
            event.ignore()
            return
        self.page.close_terminals()
        self.changer.close()
        # The waiting for a rollout ends. The rollout itself goes on in the cluster.
        self._direct_cancel.set()
        self._direct.wait()
        # A running import must not be cut off while it writes.
        self.background.wait()
        self._reading.wait()
        self.collector.stop()
        super().closeEvent(event)

    def _confirm_leaving(self, names: list[str]) -> bool:
        answer = QMessageBox.question(
            self,
            tr("A change is running"),
            tr(
                "Changes are being carried out in: {names}. The server that has begun goes on by "
                "itself, and its result is looked up at the next start. An approved reboot that "
                "has not begun and the servers after it do not take place. Close?",
                names=", ".join(names),
            ),
        )
        return answer == QMessageBox.StandardButton.Yes


def _alive(widget: QWidget) -> bool:
    return shiboken6.isValid(widget)
