# SPDX-License-Identifier: GPL-3.0-only
"""Entry point of the `hlid` command."""

from __future__ import annotations

import argparse
import signal
from collections.abc import Sequence

from hlidskjalf import __version__


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hlid", description="Hlidskjalf desktop app")
    parser.add_argument("--version", action="version", version=f"Hlidskjalf {__version__}")
    parser.parse_args(argv)

    # Imported late so that --version and --help work without a display or Qt libraries.
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from hlidskjalf import i18n
    from hlidskjalf.window import MainWindow

    # The terminal loads the web engine later, which is only possible with this set now.
    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts)
    app = QApplication.instance() or QApplication(["hlid"])
    app.setApplicationName("hlidskjalf")
    app.setApplicationDisplayName("Hlidskjalf")
    app.setApplicationVersion(__version__)
    # Wayland desktops use this to match the window with its .desktop file.
    app.setDesktopFileName("hlidskjalf")
    app.setWindowIcon(QIcon.fromTheme("hlidskjalf"))

    i18n.install(app)

    # Qt's event loop never returns to Python while idle, so Python's own
    # Ctrl+C handler would not run.
    signal.signal(signal.SIGINT, signal.SIG_DFL)

    window = MainWindow()
    window.show()
    window.resume_changes()
    return app.exec()
