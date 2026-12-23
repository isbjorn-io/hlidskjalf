# SPDX-License-Identifier: GPL-3.0-only
"""What the LLM wrote, shown as a draft. Nothing is used before the user takes it over."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf.i18n import tr


class DraftDialog(QDialog):
    """`taken` carries the text, as the user may have changed it, if it can be taken over."""

    taken = Signal(str)

    def __init__(self, title: str, parent: QWidget | None = None, *, take_over: bool = False):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(640, 420)
        self.note = QLabel(tr("Asking the LLM…"))
        self.note.setWordWrap(True)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(not take_over)
        self.text.hide()
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.copy = self.buttons.addButton(tr("Copy"), QDialogButtonBox.ButtonRole.ActionRole)
        self.copy.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(self.text.toPlainText())
        )
        self.take = self.buttons.addButton(tr("Take over"), QDialogButtonBox.ButtonRole.AcceptRole)
        self.take.setVisible(take_over)
        self.take.clicked.connect(self._take)
        for button in (self.copy, self.take):
            button.setEnabled(False)
        self.buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(self.note)
        layout.addWidget(self.text, 1)
        layout.addWidget(self.buttons)

    def show_draft(self, text: str, model: str) -> None:
        self.note.setText(
            tr(
                "Draft by {model}. An LLM can be wrong: check it against the facts before you "
                "use it.",
                model=model,
            )
        )
        self.note.setStyleSheet("")
        self.text.setPlainText(text)
        self.text.show()
        for button in (self.copy, self.take):
            button.setEnabled(True)

    def show_problem(self, text: str) -> None:
        self.note.setText(text)
        self.note.setStyleSheet("color: #a40000;")

    def _take(self) -> None:
        self.taken.emit(self.text.toPlainText().strip())
        self.accept()
