# SPDX-License-Identifier: GPL-3.0-only
"""Queries servers in the background, one round at a time."""

from __future__ import annotations

import threading

from hlidskjalf_core.collect import service
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QObject, Signal, Slot

from hlidskjalf.background import Background


class Collector(QObject):
    state_arrived = Signal(object)
    failed = Signal(object)
    running_changed = Signal(bool)
    _from_thread = Signal(object, object)

    def __init__(self, registry: Registry, secrets: SecretStore, parent: QObject) -> None:
        super().__init__(parent)
        self._registry = registry
        self._secrets = secrets
        self._cancel = threading.Event()
        self._background = Background(self)
        self._background.busy_changed.connect(self.running_changed)
        # Emitted in the working thread, received in this object's thread.
        self._from_thread.connect(self._arrived)

    @property
    def running(self) -> bool:
        return self._background.busy

    def start(self, workspace: Workspace, *, automatic: bool) -> None:
        if self.running and not self._cancel.is_set():
            return
        cancel = self._cancel = threading.Event()

        def work() -> None:
            with self._registry.database(workspace) as database:
                service.refresh(
                    workspace,
                    database,
                    self._secrets,
                    lambda state: self._from_thread.emit(cancel, state),
                    automatic=automatic,
                    cancel=cancel,
                )

        def failed(error: Exception) -> None:
            if not cancel.is_set():
                self.failed.emit(error)

        self._background.run(work, lambda _: None, failed)

    @Slot(object, object)
    def _arrived(self, cancel: threading.Event, state: service.State) -> None:
        # Answers of a cancelled round may belong to a workspace that is closed by now.
        if not cancel.is_set():
            self.state_arrived.emit(state)

    def cancel(self) -> None:
        self._cancel.set()

    def stop(self) -> None:
        """Cancel and wait until nothing uses the database any more."""
        self.cancel()
        self._background.wait()
