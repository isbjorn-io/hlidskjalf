# SPDX-License-Identifier: GPL-3.0-only
"""The terminal as a tab. Imported only when needed, because the web engine is large."""

from __future__ import annotations

from pathlib import Path

import shiboken6
from PySide6.QtCore import QCoreApplication, QPoint, Qt, QUrl
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QMenu, QVBoxLayout, QWidget

from hlidskjalf.i18n import tr
from hlidskjalf.session import Session

PAGE = Path(__file__).parent / "xterm" / "terminal.html"


def _profile() -> QWebEngineProfile:
    """One for all terminals. It has to outlive every page, so the application owns it."""
    app = QCoreApplication.instance()
    if not (profile := app.findChild(QWebEngineProfile, "terminal")):
        # Without a storage name nothing is kept on disk.
        profile = QWebEngineProfile(app)
        profile.setObjectName("terminal")
    return profile


class _Page(QWebEnginePage):
    def acceptNavigationRequest(self, url: QUrl, *_: object) -> bool:
        return url == QUrl.fromLocalFile(str(PAGE))


class TerminalView(QWidget):
    def __init__(self, command: list[str], folder: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session = Session(command, folder, self)
        self.view = QWebEngineView(self)
        self.page = _Page(_profile(), self.view)
        channel = QWebChannel(self.page)
        channel.registerObject("session", self.session)
        self.page.setWebChannel(channel)
        self.view.setPage(self.page)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._menu)
        self.setFocusProxy(self.view)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.view)
        self.view.load(QUrl.fromLocalFile(str(PAGE)))

    def shut_down(self) -> None:
        """End the program and the page now.

        A page that is still there when the application ends crashes the web engine,
        so this must not wait for the event loop.
        """
        self.session.stop()
        self.view.setPage(None)
        shiboken6.delete(self.page)
        self.deleteLater()

    def _menu(self, position: QPoint) -> None:
        menu = QMenu(self)
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.addAction(tr("Copy"), self.session.copy_wanted.emit)
        menu.addAction(tr("Paste"), self.session.paste)
        menu.popup(self.view.mapToGlobal(position))
