# SPDX-License-Identifier: GPL-3.0-only
"""The main window. Empty until workspaces exist."""

from PySide6.QtWidgets import QMainWindow, QWidget


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Hlidskjalf")
        self.setCentralWidget(QWidget())
        self.resize(1200, 800)
