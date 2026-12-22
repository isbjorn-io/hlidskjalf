# SPDX-License-Identifier: GPL-3.0-only
"""Image updates by merge request: the dialog from plan to approval, and their state."""

from __future__ import annotations

from hlidskjalf_core.gitops.models import ImagePlan, MergePreflight, Opened
from hlidskjalf_core.gitops.run import MergeRecord
from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFontDatabase
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QWidget,
)

from hlidskjalf.dialogs import _Button, _Dialog, plain_label
from hlidskjalf.i18n import explain, say, tr
from hlidskjalf.states import check_title, moment, result_word
from hlidskjalf.views import fill, table


class MergeDialog(_Dialog):
    """Plan a new tag for an image, look at the plan and the checks, and approve it."""

    plan_requested = Signal(str, str)
    check_requested = Signal()
    approve_requested = Signal(str)

    def __init__(
        self,
        cluster: str,
        app: str,
        images: dict[str, str],
        production: str = "",
        parent: QWidget | None = None,
    ) -> None:
        """`images`: the images of the application, each with a suggested tag or ""."""
        super().__init__(tr("Update image by merge request"), parent)
        self.setMinimumWidth(820)
        self.plan: ImagePlan | None = None
        self.preflight: MergePreflight | None = None
        self.production = production
        self.images = images
        self.image = QComboBox()
        for name in images:
            self.image.addItem(name, name)
        self.tag = QLineEdit()
        self.tag.setPlaceholderText(tr("for example 1.2.3"))
        self.make = QPushButton(tr("Make plan"))
        self.make.clicked.connect(
            lambda: self.plan_requested.emit(self.image.currentData(), self.tag.text().strip())
        )
        self.summary = plain_label("")
        self.diff = QPlainTextEdit()
        self.diff.setReadOnly(True)
        self.diff.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.diff.setMaximumHeight(160)
        self.checks = table(tr("Check"), tr("Result"), tr("Details"))
        self.checks.horizontalHeader().setStretchLastSection(True)
        self.checks.setMaximumHeight(200)
        self.name = QLineEdit()
        self.name.setPlaceholderText(production)
        self.again = QPushButton(tr("Check again"))
        self.again.clicked.connect(self.check_requested)
        self.approve = QPushButton(tr("Approve and open merge request"))
        self.approve.clicked.connect(lambda: self.approve_requested.emit(self.name.text()))
        self.link = QPushButton(tr("Open in the browser"))
        self.link.clicked.connect(self._open_link)
        self._url = ""

        self.body.addWidget(
            plain_label(
                tr(
                    "{app} in {cluster} comes from Git. The app opens a merge request and never "
                    "merges it. That stays with you in GitLab. Afterwards the app follows the "
                    "rollout and checks whether the vulnerabilities are gone.",
                    app=app,
                    cluster=cluster,
                )
            )
        )
        form = QFormLayout()
        form.addRow(tr("Image:"), self.image)
        row = QHBoxLayout()
        row.addWidget(self.tag, 1)
        row.addWidget(self.make)
        form.addRow(tr("New tag:"), row)
        self.body.addLayout(form)
        self.body.addWidget(self.summary)
        self.body.addWidget(self.diff)
        self.body.addWidget(self.checks)
        if production:
            self.body.addWidget(
                plain_label(
                    tr("Production workspace: type its name to approve: {name}", name=production)
                )
            )
            self.body.addWidget(self.name)
        tools = QHBoxLayout()
        for button in (self.again, self.approve, self.link):
            tools.addWidget(button)
        tools.addStretch()
        self.body.addLayout(tools)
        self.buttons.setStandardButtons(_Button.Close)
        self.body.addWidget(self.buttons)
        for button in (self.make, self.again, self.approve, self.link):
            button.setAutoDefault(False)
        self.image.currentIndexChanged.connect(self._image_changed)
        self.tag.textChanged.connect(self._update_buttons)
        self.name.textChanged.connect(self._update_buttons)
        self._image_changed()
        self.show_busy(False)

    def _image_changed(self) -> None:
        self.tag.setText(self.images.get(self.image.currentData() or "", ""))
        self._update_buttons()

    def show_busy(self, busy: bool, text: str = "") -> None:
        self._busy = busy
        if text:
            self.summary.setText(text)
        self._update_buttons()

    def show_plan(self, plan: ImagePlan, preflight: MergePreflight | None) -> None:
        self.plan, self.preflight = plan, preflight
        self.diff.setPlainText(plan.diff)
        self.summary.setText(plan_text(plan))
        fill(
            self.checks,
            (
                (check_title(c.name), result_word(c.result), say(c.text))
                for c in (preflight.checks if preflight else ())
            ),
        )
        self.show_busy(False)

    def show_problem(self, error: Exception) -> None:
        self.summary.setText(explain(error))
        self.show_busy(False)

    def show_opened(self, opened: Opened) -> None:
        self._url = opened.url
        if opened.reused:
            text = tr("The open merge request !{iid} is used. Nothing was written.", iid=opened.iid)
        else:
            text = tr("Merge request !{iid} is open. Merging it is up to you.", iid=opened.iid)
        self.summary.setText(text)
        self.plan = None
        self.show_busy(False)

    def _ready(self) -> bool:
        plan, checked = self.plan, self.preflight
        if plan is None or checked is None or not plan.executable or checked.blocked:
            return False
        return not self.production or self.name.text().strip() == self.production

    def _update_buttons(self) -> None:
        busy = getattr(self, "_busy", False)
        self.make.setEnabled(not busy and bool(self.tag.text().strip()))
        self.again.setEnabled(not busy and self.plan is not None and self.plan.executable)
        self.approve.setEnabled(not busy and self._ready())
        self.link.setVisible(self._url.startswith(("https://", "http://")))

    def _open_link(self) -> None:
        if self._url.startswith(("https://", "http://")):
            QDesktopServices.openUrl(QUrl(self._url))


def plan_text(plan: ImagePlan) -> str:
    """What the plan does, in a few lines."""
    if plan.problem:
        return tr("No change possible: {reason}", reason=say(plan.problem))
    lines = [tr("{image} → {target}", image=plan.image, target=plan.target)]
    files = ", ".join(edit.path for edit in plan.files)
    if plan.reuse:
        lines.append(
            tr(
                "The open merge request !{iid} does that already and is used: {title}",
                iid=plan.reuse.iid,
                title=plan.reuse.title,
            )
        )
    else:
        lines.append(
            tr(
                "In {repo}, branch {branch}: {files}. New branch: {name}",
                repo=plan.repo,
                branch=plan.branch,
                files=files,
                name=plan.source_branch,
            )
        )
    if plan.compared:
        lines.append(
            tr(
                "Fixed: {fixed}. Remaining: {remaining}. New: {added}.",
                fixed=len(plan.fixed),
                remaining=len(plan.remaining),
                added=len(plan.added),
            )
        )
        if plan.fixed:
            lines.append(
                ", ".join(v.id for v in plan.fixed[:12]) + (" …" if len(plan.fixed) > 12 else "")
            )
    for gap in plan.gaps:
        lines.append(say(gap))
    if plan.clusters:
        lines.append(tr("Also changed by the merge: {names}", names=", ".join(plan.clusters)))
    return "\n".join(lines)


def merge_rows(records: list[MergeRecord], plans: dict[str, ImagePlan]):
    """Application, image, merge request, state and time, newest first."""
    for entry in records:
        plan = plans.get(entry.approval.plan)
        if plan is None:
            continue
        request = f"!{entry.opened.iid}" if entry.opened else ""
        yield (
            plan.app,
            f"{plan.image} → {plan.target}",
            request,
            state_text(entry),
            moment(entry.ended_at or entry.approval.approved_at),
        )


def state_text(entry: MergeRecord) -> str:
    if entry.end:
        if entry.end.state == "done":
            gone = len(entry.follow_up.gone) if entry.follow_up else 0
            return tr("done, vulnerabilities gone: {count}", count=gone)
        if entry.end.state == "closed":
            return tr("closed in GitLab")
        reason = say(entry.end.reason) if entry.end.reason else ""
        return tr("failed: {reason}", reason=reason)
    if entry.rolled_out_at:
        return tr("rolled out, waiting for the vulnerability check")
    if entry.merged_at:
        return tr("merged, waiting for the rollout")
    if entry.opened:
        return tr("open, waiting for the merge")
    return tr("approved")
