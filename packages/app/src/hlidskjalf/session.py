# SPDX-License-Identifier: GPL-3.0-only
"""A program in a pseudo terminal. The page in xterm/ shows what it prints."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import os
import pty
import signal
import struct
import subprocess
import termios
from pathlib import Path

from PySide6.QtCore import QObject, QSocketNotifier, QTimer, Signal, Slot
from PySide6.QtGui import QGuiApplication

from hlidskjalf.i18n import tr

CHUNK = 64 * 1024
# Reading pauses while this much is not drawn yet. Otherwise a long output fills the memory.
UNDRAWN = 1024 * 1024
# How long a program may still have output after it ended.
_CLOSE_MS = 100


class Session(QObject):
    output = Signal(str)  # base64, because characters may be split between two chunks
    pasted = Signal(str)
    copy_wanted = Signal()
    running_changed = Signal(bool)
    # The program ended by itself without an error, as after exit or logout.
    logged_out = Signal()

    def __init__(self, command: list[str], folder: Path, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._command, self._folder = command, folder
        self._process: subprocess.Popen | None = None
        self._terminal = -1
        self._size = (80, 24)
        self._undrawn = 0
        self._unsent = b""
        self._reader: QSocketNotifier | None = None
        self._writer: QSocketNotifier | None = None
        # Children of the program can keep the terminal open after it ended.
        self._watch = QTimer(self, interval=_CLOSE_MS)
        self._watch.timeout.connect(self._check)

    @property
    def running(self) -> bool:
        return self._process is not None

    def start(self) -> None:
        if self.running:
            return
        self._terminal, inner = pty.openpty()
        self._undrawn, self._unsent = 0, b""
        os.set_blocking(self._terminal, False)
        self._apply_size()
        try:
            # setsid gives it a controlling terminal, on which ssh asks for passwords.
            self._process = subprocess.Popen(
                ["setsid", "--ctty", *self._command],
                stdin=inner,
                stdout=inner,
                stderr=inner,
                cwd=self._folder,
                env={**os.environ, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            )
        except OSError as exc:
            os.close(self._terminal)
            self._print(tr("The terminal could not be started: {reason}", reason=exc))
            return
        finally:
            os.close(inner)
        self._reader = QSocketNotifier(self._terminal, QSocketNotifier.Type.Read, self)
        self._reader.activated.connect(self._read)
        self._writer = QSocketNotifier(self._terminal, QSocketNotifier.Type.Write, self)
        self._writer.setEnabled(False)
        self._writer.activated.connect(self._write)
        self._watch.start()
        self.running_changed.emit(True)

    def stop(self) -> None:
        """Hang up, as if the window of a terminal was closed."""
        if not self._process:
            return
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self._process.pid, signal.SIGHUP)
        self._close()

    # --- called by the page -------------------------------------------------

    @Slot(int, int)
    def ready(self, columns: int, rows: int) -> None:
        self.resize(columns, rows)
        self.start()

    @Slot(int, int)
    def resize(self, columns: int, rows: int) -> None:
        self._size = (max(1, min(columns, 1000)), max(1, min(rows, 1000)))
        if self.running:
            self._apply_size()

    @Slot(str)
    def send(self, text: str) -> None:
        if self.running:
            self._unsent += text.encode("utf-8", "replace")
            self._write()
        elif "\r" in text:
            self.start()

    @Slot(str)
    def send_binary(self, encoded: str) -> None:
        if self.running:
            self._unsent += base64.b64decode(encoded)
            self._write()

    @Slot(int)
    def acknowledge(self, drawn: int) -> None:
        self._undrawn = max(0, self._undrawn - drawn)
        if self._reader and self._undrawn < UNDRAWN:
            self._reader.setEnabled(True)

    @Slot(str)
    def copy(self, text: str) -> None:
        if text:
            QGuiApplication.clipboard().setText(text)

    @Slot()
    def paste(self) -> None:
        if text := QGuiApplication.clipboard().text():
            self.pasted.emit(text)

    # --- the pseudo terminal ------------------------------------------------
    # Everything connected to a signal needs @Slot. Otherwise PySide adds it to the object
    # later, which renumbers its signals, and none of them reaches the page any more.

    def _apply_size(self) -> None:
        columns, rows = self._size
        fcntl.ioctl(self._terminal, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    @Slot()
    def _read(self) -> bool:
        """Pass on one piece of output. False if there is none."""
        try:
            data = os.read(self._terminal, CHUNK)
        except BlockingIOError:
            return False
        except OSError:  # Linux reports the end of a terminal as an error
            data = b""
        if not data:
            self._reader.setEnabled(False)
            return False
        self._undrawn += len(data)
        if self._undrawn >= UNDRAWN:
            self._reader.setEnabled(False)
        self.output.emit(base64.b64encode(data).decode("ascii"))
        return True

    @Slot()
    def _write(self) -> None:
        if not self.running:
            return
        try:
            sent = os.write(self._terminal, self._unsent[:CHUNK]) if self._unsent else 0
        except BlockingIOError:
            sent = 0
        except OSError:
            self._unsent = b""
            return
        self._unsent = self._unsent[sent:]
        self._writer.setEnabled(bool(self._unsent))

    @Slot()
    def _check(self) -> None:
        if self._process.poll() is None or self._undrawn >= UNDRAWN:
            return
        while self._read():
            if self._undrawn >= UNDRAWN:
                return  # goes on after the page has drawn it
        if self._close() == 0:
            self.logged_out.emit()
            return
        self._print(tr("The connection is closed. Enter connects again."))

    def _print(self, text: str) -> None:
        data = f"\r\n\x1b[7m {text} \x1b[0m\r\n".encode()
        self.output.emit(base64.b64encode(data).decode("ascii"))

    def _close(self) -> int | None:
        """End the terminal. The exit code of the program, if it ended by itself."""
        self._watch.stop()
        for notifier in (self._reader, self._writer):
            notifier.setEnabled(False)
            notifier.deleteLater()
        self._reader = self._writer = None
        os.close(self._terminal)
        process, self._process = self._process, None
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1)
        self.running_changed.emit(False)
        return process.returncode
