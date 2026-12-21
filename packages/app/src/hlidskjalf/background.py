# SPDX-License-Identifier: GPL-3.0-only
"""Running slow work outside the user interface thread."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(object)


class _Job(QRunnable):
    def __init__(self, work: Callable[[], Any]) -> None:
        super().__init__()
        self.work = work
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result = self.work()
        except Exception as exc:  # handed over to the user interface
            self.signals.failed.emit(exc)
        else:
            self.signals.done.emit(result)


class Background(QObject):
    """Runs one job at a time, so that two changes never write the same file at once.

    Results arrive in the thread this object lives in.
    """

    busy_changed = Signal(bool)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(1)
        self._jobs: dict[QObject, tuple[_Job, Callable, Callable]] = {}

    @property
    def busy(self) -> bool:
        return bool(self._jobs)

    def run(
        self,
        work: Callable[[], Any],
        done: Callable[[Any], None],
        failed: Callable[[Exception], None],
    ) -> None:
        job = _Job(work)
        job.setAutoDelete(False)  # Python owns it until the result has arrived
        self._jobs[job.signals] = (job, done, failed)
        # Bound methods of this object make Qt queue the call into its thread.
        job.signals.done.connect(self._done)
        job.signals.failed.connect(self._failed)
        if len(self._jobs) == 1:
            self.busy_changed.emit(True)
        self._pool.start(job)

    @Slot(object)
    def _done(self, result: object) -> None:
        self._finish(1, result)

    @Slot(object)
    def _failed(self, error: object) -> None:
        self._finish(2, error)

    def _finish(self, which: int, value: object) -> None:
        entry = self._jobs.pop(self.sender())
        if not self._jobs:
            self.busy_changed.emit(False)
        entry[which](value)

    def wait(self) -> None:
        self._pool.waitForDone()
