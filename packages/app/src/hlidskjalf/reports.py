# SPDX-License-Identifier: GPL-3.0-only
"""The dialog for the maintenance report: period, language, preview and saving.

Imported only when needed, because the web engine is large.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import shiboken6
from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.report import build, design
from hlidskjalf_core.report.models import Report
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QCoreApplication, QDate, QMarginsF, QTemporaryDir, QUrl, Signal
from PySide6.QtGui import QPageLayout, QPageSize
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QComboBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from hlidskjalf import report as pages
from hlidskjalf.background import Background
from hlidskjalf.i18n import current_language, explain, tr

PAGE_NAME = "report.html"


def _profile() -> QWebEngineProfile:
    """Nothing is kept on disk, and the page may neither run scripts nor load anything."""
    app = QCoreApplication.instance()
    if not (profile := app.findChild(QWebEngineProfile, "report")):
        profile = QWebEngineProfile(app)
        profile.setObjectName("report")
        settings = profile.settings()
        settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, False)
        settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False)
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False
        )
        settings.setAttribute(QWebEngineSettings.WebAttribute.AutoLoadImages, True)
    return profile


class _Page(QWebEnginePage):
    def __init__(self, allowed: QUrl, parent: QWidget) -> None:
        super().__init__(_profile(), parent)
        self.allowed = allowed

    def acceptNavigationRequest(self, url: QUrl, *_: object) -> bool:
        return url == self.allowed


class ReportDialog(QDialog):
    """Works out the report in the background and shows it. Saving writes three files."""

    shown = Signal()
    saved = Signal(list)
    failed = Signal(str)
    draft_requested = Signal()

    def __init__(self, registry: Registry, workspace: Workspace, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(tr("Maintenance report"))
        self.resize(1000, 800)
        self.registry, self.workspace = registry, workspace
        self.report: Report | None = None
        self.logo = ""
        self.background = Background(self)
        self.folder = QTemporaryDir()
        self.file = Path(self.folder.path()) / PAGE_NAME
        self._pending: tuple[Path, list[Path]] | None = None

        period = build.previous_month(dt.date.today())
        last = (period.end - dt.timedelta(days=1)).date()
        self.start = QDateEdit(QDate(period.start.year, period.start.month, period.start.day))
        self.end = QDateEdit(QDate(last.year, last.month, last.day))
        for field in (self.start, self.end):
            field.setCalendarPopup(True)
            field.setDisplayFormat("dd.MM.yyyy" if current_language() == "de" else "yyyy-MM-dd")
        self.language = QComboBox()
        self.language.addItem("Deutsch", "de")
        self.language.addItem("English", "en")
        self.language.setCurrentIndex(0 if current_language() == "de" else 1)
        self.make = QPushButton(tr("Show"))
        self.make.clicked.connect(self.make_report)
        self.draft = QPushButton(tr("Draft summary with LLM…"))
        self.draft.setVisible(workspace.config.llm.enabled)
        self.draft.setEnabled(False)
        self.draft.clicked.connect(self.draft_requested)
        row = QHBoxLayout()
        for widget in (
            QLabel(tr("From:")), self.start, QLabel(tr("To:")), self.end,
            QLabel(tr("Language:")), self.language, self.make,
        ):  # fmt: skip
            row.addWidget(widget)
        row.addStretch(1)
        row.addWidget(self.draft)
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText(tr("Notes for the reader, shown in the summary (optional)"))
        self.notes.setMaximumHeight(90)
        self.view = QWebEngineView(self)
        self.page = _Page(QUrl.fromLocalFile(str(self.file)), self.view)
        self.view.setPage(self.page)
        self.problem = QLabel()
        self.problem.setWordWrap(True)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.save = self.buttons.addButton(tr("Save…"), QDialogButtonBox.ButtonRole.ActionRole)
        self.save.setEnabled(False)
        self.save.clicked.connect(self._ask_save)
        self.buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addLayout(row)
        layout.addWidget(self.notes)
        layout.addWidget(self.view, 1)
        layout.addWidget(self.problem)
        layout.addWidget(self.buttons)
        self.language.currentIndexChanged.connect(self._show)
        self.notes.textChanged.connect(lambda: self.save.setEnabled(False))
        self.page.loadFinished.connect(self._loaded)
        self.page.pdfPrintingFinished.connect(self._printed)

    # --- making and showing -----------------------------------------------------------

    def make_report(self) -> None:
        first, last = self.start.date().toPython(), self.end.date().toPython()
        if last < first:
            self._fail(tr("The end of the period is before its start."))
            return
        period = build.days(first, last)
        registry, workspace = self.registry, self.workspace

        def work() -> tuple[Report, str]:
            with registry.database(workspace) as database:
                found = build.build(workspace, database, period)
            return found, design.logo(workspace)

        self.make.setEnabled(False)
        self.save.setEnabled(False)
        self.draft.setEnabled(False)  # a draft must be about the period that is shown
        self.problem.setText(tr("The report is being worked out…"))
        self.background.run(work, self._made, self._error)

    def _made(self, result: tuple[Report, str]) -> None:
        self.report, self.logo = result
        self.draft.setEnabled(True)
        self.make.setEnabled(True)
        self._show()

    def _error(self, error: Exception) -> None:
        self.make.setEnabled(True)
        self._fail(explain(error))

    def _fail(self, text: str) -> None:
        self.problem.setText(text)
        self.failed.emit(text)

    def take_over(self, text: str) -> None:
        """A draft the user accepted goes below what is already written."""
        current = self.notes.toPlainText().strip()
        self.notes.setPlainText(f"{current}\n\n{text}" if current else text)
        self._show()

    def html(self) -> str:
        return pages.render(
            self.report,
            self.language.currentData(),
            self.workspace.config.report,
            self.logo,
            self.notes.toPlainText(),
        )

    def _show(self) -> None:
        if self.report is None:
            return
        self.save.setEnabled(False)
        self.file.write_text(self.html(), encoding="utf-8")
        self.page.load(QUrl.fromLocalFile(str(self.file)))

    def _loaded(self, ok: bool) -> None:
        if not ok:
            self._fail(tr("The preview could not be shown."))
            return
        self.problem.setText("")
        self.save.setEnabled(True)
        self.shown.emit()

    # --- saving -----------------------------------------------------------------------

    def _ask_save(self) -> None:
        name = f"{self.workspace.config.name}-{self.start.date().toString('yyyy-MM-dd')}.pdf"
        chosen, _ = QFileDialog.getSaveFileName(
            self, tr("Save report"), str(Path.home() / name), tr("PDF (*.pdf)")
        )
        if chosen:
            self.save_to(Path(chosen))

    def save_to(self, pdf: Path) -> None:
        """Writes the PDF, and next to it the page and the raw data under the same name."""
        if pdf.suffix.lower() != ".pdf":
            pdf = pdf.with_name(pdf.name + ".pdf")
        html, raw = pdf.with_suffix(".html"), pdf.with_suffix(".json")
        # Notes may have changed since the preview: the PDF shows what is saved.
        text = self.html()
        try:
            html.write_text(text, encoding="utf-8")
            build.save_json(self.report, raw)
        except (OSError, HlidError) as exc:
            self._fail(tr("The report could not be saved: {reason}", reason=explain(exc)))
            return
        self._pending = (pdf, [pdf, html, raw])
        self.save.setEnabled(False)
        self.problem.setText(tr("The PDF is being written…"))
        if text != self.file.read_text(encoding="utf-8"):
            self.file.write_text(text, encoding="utf-8")
            self.page.loadFinished.connect(self._print_once)
            self.page.load(QUrl.fromLocalFile(str(self.file)))
        else:
            self._print()

    def _print_once(self, _ok: bool) -> None:
        self.page.loadFinished.disconnect(self._print_once)
        self._print()

    def _print(self) -> None:
        layout = QPageLayout(
            QPageSize(QPageSize.PageSizeId.A4),
            QPageLayout.Orientation.Portrait,
            QMarginsF(16, 18, 16, 18),
            QPageLayout.Unit.Millimeter,
        )
        self.page.printToPdf(str(self._pending[0]), layout)

    def _printed(self, path: str, ok: bool) -> None:
        if self._pending is None or Path(path) != self._pending[0]:
            return
        files = self._pending[1]
        self._pending = None
        self.save.setEnabled(True)
        if not ok:
            self._fail(tr("The PDF could not be written to {path}.", path=path))
            return
        self.problem.setText(tr("Saved: {names}", names=", ".join(f.name for f in files)))
        self.saved.emit(files)

    def done(self, result: int) -> None:
        # A page that outlives the application crashes the web engine.
        self.view.setPage(None)
        shiboken6.delete(self.page)
        super().done(result)
