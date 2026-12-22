# SPDX-License-Identifier: GPL-3.0-only
"""Queries servers and matches vulnerabilities in the background, one round at a time."""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from hlidskjalf_core import credentials, inventory
from hlidskjalf_core.cluster import clusters as cluster_list
from hlidskjalf_core.cluster import service as clusters
from hlidskjalf_core.collect import service
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.direct import run as direct
from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.gitops import run as merges
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QObject, Signal, Slot

from hlidskjalf.background import Background


class Collector(QObject):
    state_arrived = Signal(object)
    report_arrived = Signal(str, object)
    cluster_report_arrived = Signal(str, object)
    cluster_arrived = Signal(object)
    clusters_failed = Signal(object)
    failed = Signal(object)
    # Matching vulnerabilities failed. The state of the servers is still valid.
    check_failed = Signal(object)
    running_changed = Signal(bool)
    # Something happened to a merge request that the app opened.
    merges_changed = Signal()
    _merges_from_thread = Signal(object)
    _from_thread = Signal(object, object)
    _report_from_thread = Signal(object, str, object)
    _cluster_report_from_thread = Signal(object, str, object)
    _problem_from_thread = Signal(object, object)
    _cluster_from_thread = Signal(object, object)
    _clusters_from_thread = Signal(object, object)

    def __init__(self, registry: Registry, secrets: SecretStore, parent: QObject) -> None:
        super().__init__(parent)
        self._registry = registry
        self._secrets = secrets
        self._cancel = threading.Event()
        self._background = Background(self)
        self._background.busy_changed.connect(self.running_changed)
        # Emitted in the working thread, received in this object's thread.
        self._from_thread.connect(self._arrived)
        self._report_from_thread.connect(self._report_arrived)
        self._cluster_report_from_thread.connect(self._cluster_report_arrived)
        self._problem_from_thread.connect(self._check_failed)
        self._cluster_from_thread.connect(self._cluster_arrived)
        self._clusters_from_thread.connect(self._clusters_failed)
        self._merges_from_thread.connect(self._merges_changed)

    @property
    def running(self) -> bool:
        return self._background.busy

    def start(self, workspace: Workspace, *, automatic: bool) -> None:
        """Ask servers and clusters, then match the answers with the vulnerability data at hand."""

        def work(database: Database, cancel: threading.Event) -> None:
            # Next to each other: a silent server must not hold up the clusters.
            with ThreadPoolExecutor(1) as pool:
                pool.submit(self._ask_clusters, workspace, cancel, automatic)
                service.refresh(
                    workspace,
                    database,
                    self._secrets,
                    lambda state: self._from_thread.emit(cancel, state),
                    automatic=automatic,
                    cancel=cancel,
                )
            if not cancel.is_set():
                # A new image that was rolled out by merge request is fetched to check it.
                self._follow(workspace, database, cancel)
                waiting = merges.waiting(database)
                self._check(workspace, database, cancel, download=waiting)

        self._start(workspace, work)

    def _ask_clusters(self, workspace: Workspace, cancel: threading.Event, automatic: bool) -> None:
        try:
            with self._registry.database(workspace) as database:
                clusters.refresh(
                    workspace,
                    database,
                    self._registry.trust(workspace),
                    lambda state: self._cluster_from_thread.emit(cancel, state),
                    automatic=automatic,
                    gitlab=credentials.gitlab_access(workspace, self._secrets),
                    cancel=cancel,
                )
        except Exception as exc:  # handed over to the user interface
            self._clusters_from_thread.emit(cancel, exc)

    def check(self, workspace: Workspace) -> None:
        """Match vulnerabilities, with downloads. The servers are not contacted."""
        self._start(
            workspace,
            lambda database, cancel: self._check(workspace, database, cancel, download=True),
        )

    def _check(
        self, workspace: Workspace, database: Database, cancel: threading.Event, *, download: bool
    ) -> None:
        try:
            listed = cluster_list.load(workspace)
        except HlidError:
            listed = []  # already reported where the clusters are shown
        try:
            cve.check(
                database,
                [host.name for host in inventory.read_hosts(workspace)],
                cache=self._registry.cache,
                files=self._registry.files(workspace),
                on_report=lambda host, report: self._report_from_thread.emit(cancel, host, report),
                download=download,
                cancel=cancel,
                clusters=listed,
                on_cluster_report=lambda name, report: self._cluster_report_from_thread.emit(
                    cancel, name, report
                ),
                logins=credentials.logins(workspace, self._secrets),
            )
        except Exception as exc:  # handed over to the user interface
            self._problem_from_thread.emit(cancel, exc)
        else:
            self._follow(workspace, database, cancel)

    def _follow(self, workspace: Workspace, database: Database, cancel: threading.Event) -> None:
        """What became of merge requests and of changes the app could not wait for to the end."""
        try:
            access = credentials.gitlab_access(workspace, self._secrets)
            changed = merges.follow(workspace, database, access)
            changed += direct.follow(workspace, database, self._registry.trust(workspace))
            if changed:
                self._merges_from_thread.emit(cancel)
        except HlidError as exc:
            self._problem_from_thread.emit(cancel, exc)

    @Slot(object)
    def _merges_changed(self, cancel: threading.Event) -> None:
        if not cancel.is_set():
            self.merges_changed.emit()

    def _start(
        self, workspace: Workspace, work: Callable[[Database, threading.Event], None]
    ) -> None:
        if self.running and not self._cancel.is_set():
            return
        cancel = self._cancel = threading.Event()

        def run() -> None:
            with self._registry.database(workspace) as database:
                work(database, cancel)

        def failed(error: Exception) -> None:
            if not cancel.is_set():
                self.failed.emit(error)

        self._background.run(run, lambda _: None, failed)

    @Slot(object, object)
    def _arrived(self, cancel: threading.Event, state: service.State) -> None:
        # Answers of a cancelled round may belong to a workspace that is closed by now.
        if not cancel.is_set():
            self.state_arrived.emit(state)

    @Slot(object, str, object)
    def _report_arrived(self, cancel: threading.Event, host: str, report: Report) -> None:
        if not cancel.is_set():
            self.report_arrived.emit(host, report)

    @Slot(object, str, object)
    def _cluster_report_arrived(self, cancel: threading.Event, name: str, report: Report) -> None:
        if not cancel.is_set():
            self.cluster_report_arrived.emit(name, report)

    @Slot(object, object)
    def _check_failed(self, cancel: threading.Event, error: Exception) -> None:
        if not cancel.is_set():
            self.check_failed.emit(error)

    @Slot(object, object)
    def _cluster_arrived(self, cancel: threading.Event, state: clusters.State) -> None:
        if not cancel.is_set():
            self.cluster_arrived.emit(state)

    @Slot(object, object)
    def _clusters_failed(self, cancel: threading.Event, error: Exception) -> None:
        if not cancel.is_set():
            self.clusters_failed.emit(error)

    def cancel(self) -> None:
        self._cancel.set()

    def stop(self) -> None:
        """Cancel and wait until nothing uses the database any more."""
        self.cancel()
        self._background.wait()
