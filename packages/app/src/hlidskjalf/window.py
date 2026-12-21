# SPDX-License-Identifier: GPL-3.0-only
"""The main window: connects the pages with the core."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from hlidskjalf_core import credentials, inventory, sshconfig, workspace
from hlidskjalf_core.collect import service
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.secrets import SecretServiceStore, SecretStore, missing
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QFile, QFileSystemWatcher, Qt, QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QFileDialog, QMainWindow, QMessageBox, QStackedWidget

from hlidskjalf.background import Background
from hlidskjalf.collector import Collector
from hlidskjalf.dialogs import (
    AddHostDialog,
    CredentialsDialog,
    DeleteWorkspaceDialog,
    NewWorkspaceDialog,
    SettingsDialog,
    SshImportDialog,
    import_summary,
)
from hlidskjalf.i18n import explain, tr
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
        self.collector = Collector(self.registry, self.secrets, self)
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
        self.background.busy_changed.connect(self.page.set_busy)
        self.collector.running_changed.connect(self.page.set_collecting)
        self.collector.state_arrived.connect(self.page.show_state)
        self.collector.failed.connect(self._refresh_failed)
        self.collector.report_arrived.connect(self.page.show_report)
        self.collector.check_failed.connect(self._check_failed)
        self.page.check_requested.connect(self.check)
        self.page.settings_requested.connect(self._ask_settings)
        self.page.terminal_requested.connect(self.open_terminal)
        self.page.exposed_changed.connect(self.set_exposed)
        self.pages = QStackedWidget()
        self.pages.addWidget(self.start)
        self.pages.addWidget(self.page)
        self.setCentralWidget(self.pages)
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

    def _ask_settings(self) -> None:
        dialog = SettingsDialog(self.workspace, self)
        if dialog.exec():
            self.save_settings(dialog.settings())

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
            paths = [root, root / workspace.WORKSPACE_FILE, self.workspace.inventory_dir]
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
    ) -> None:
        """Run work for the open workspace and drop the result if another one is open by then."""
        started_for = self.workspace.root
        failed = failed or self.show_error

        def if_current(callback: Callable[[Any], None]) -> Callable[[Any], None]:
            def call(value: Any) -> None:
                if self.workspace and self.workspace.root == started_for:
                    callback(value)

            return call

        self.background.run(work, if_current(done), if_current(failed))

    # --- changing servers ---------------------------------------------------

    def add_host(self, host: inventory.Host) -> None:
        current = self.workspace
        self._run(lambda: inventory.add_host(current, host), lambda _: self._refresh_hosts())

    def remove_host(self, name: str) -> None:
        current = self.workspace
        self._run(lambda: inventory.remove_host(current, name), lambda _: self._refresh_hosts())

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
        self.page.close_terminals()
        # A running import must not be cut off while it writes.
        self.background.wait()
        self.collector.stop()
        super().closeEvent(event)
