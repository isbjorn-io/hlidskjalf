# SPDX-License-Identifier: GPL-3.0-only
"""Updates of applications in clusters: by merge request, or directly with kubectl or helm.

One dialog leads from the plan to the approval for both ways, and one table shows their state.
"""

from __future__ import annotations

from hlidskjalf_core.direct.models import CHART, HELM, DirectEnd, DirectPlan
from hlidskjalf_core.direct.run import DirectRecord
from hlidskjalf_core.gitops.models import ImagePlan, MergePreflight, Opened
from hlidskjalf_core.gitops.run import MergeRecord
from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFontDatabase
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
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

    # Image, tag or version of the chart, and where the chart comes from.
    plan_requested = Signal(str, str, str)
    check_requested = Signal()
    approve_requested = Signal(str)
    stop_requested = Signal()

    def __init__(
        self,
        cluster: str,
        app: str,
        images: dict[str, str],
        production: str = "",
        parent: QWidget | None = None,
        *,
        way: str = "merge",
        release: str = "",
        source: str = "",
    ) -> None:
        """`images`: the images of the application, each with a suggested tag or "".

        `way` is "merge", "kubectl" or "helm". A release of helm may also get a new chart.
        """
        title = (
            tr("Update image by merge request") if way == "merge" else tr("Update in the cluster")
        )
        super().__init__(title, parent)
        self.setMinimumWidth(820)
        self.way = way
        self.plan: ImagePlan | DirectPlan | None = None
        self.preflight: MergePreflight | None = None
        self.production = production
        self.images = images
        self.image = QComboBox()
        for name in images:
            self.image.addItem(name, name)
        self.tag = QLineEdit()
        self.tag.setPlaceholderText(tr("for example 1.2.3"))
        self.make = QPushButton(tr("Make plan"))
        self.make.clicked.connect(self._plan_clicked)
        self.change = QComboBox()
        self.change.addItem(tr("New tag of an image"), "image")
        self.change.addItem(tr("New version of the chart"), CHART)
        self.source = QLineEdit(source)
        self.source.setPlaceholderText(tr("https://… or oci://…"))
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
        self.approve = QPushButton(
            tr("Approve and open merge request") if way == "merge" else tr("Approve and carry out")
        )
        self.approve.clicked.connect(lambda: self.approve_requested.emit(self.name.text()))
        self.link = QPushButton(tr("Open in the browser"))
        self.link.clicked.connect(self._open_link)
        self.stop = QPushButton(tr("Stop waiting"))
        self.stop.clicked.connect(self.stop_requested)
        self.stop.setVisible(False)
        self._url = ""

        if way == "merge":
            intro = tr(
                "{app} in {cluster} comes from Git. The app opens a merge request and never "
                "merges it. That stays with you in GitLab. Afterwards the app follows the "
                "rollout and checks whether the vulnerabilities are gone.",
                app=app,
                cluster=cluster,
            )
        elif way == HELM:
            intro = tr(
                "{app} in {cluster} belongs to the Helm release {release}. After a dry run on "
                "the server the app runs helm upgrade and waits for the rollout. If the new "
                "version does not get ready, it stops there, and the old version keeps running.",
                app=app,
                cluster=cluster,
                release=release,
            )
        else:
            intro = tr(
                "No tool manages {app} in {cluster}. After a dry run on the server the app "
                "changes the image with kubectl and waits for the rollout. If the new version "
                "does not get ready, it stops there, and the old version keeps running.",
                app=app,
                cluster=cluster,
            )
        self.body.addWidget(plain_label(intro))
        form = QFormLayout()
        if way == HELM:
            form.addRow(tr("Change:"), self.change)
            form.addRow(tr("Chart from:"), self.source)
        form.addRow(tr("Image:"), self.image)
        row = QHBoxLayout()
        row.addWidget(self.tag, 1)
        row.addWidget(self.make)
        self.tag_label = QLabel(tr("New tag:"))
        form.addRow(self.tag_label, row)
        self.form = form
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
        for button in (self.again, self.approve, self.stop, self.link):
            tools.addWidget(button)
        tools.addStretch()
        self.body.addLayout(tools)
        self.buttons.setStandardButtons(_Button.Close)
        self.body.addWidget(self.buttons)
        for button in (self.make, self.again, self.approve, self.stop, self.link):
            button.setAutoDefault(False)
        self.image.currentIndexChanged.connect(self._image_changed)
        self.change.currentIndexChanged.connect(self._change_changed)
        self.source.textChanged.connect(self._update_buttons)
        self.tag.textChanged.connect(self._update_buttons)
        self.name.textChanged.connect(self._update_buttons)
        self._image_changed()
        self.show_busy(False)

    def _image_changed(self) -> None:
        self.tag.setText(self.images.get(self.image.currentData() or "", ""))
        self._update_buttons()

    def _change_changed(self) -> None:
        chart = self.change.currentData() == CHART
        self.form.setRowVisible(self.image, not chart)
        self.tag_label.setText(tr("New version:") if chart else tr("New tag:"))
        self.tag.setPlaceholderText(tr("for example 1.2.3"))
        if chart:
            self.tag.clear()
        else:
            self._image_changed()

    def _plan_clicked(self) -> None:
        chart = self.way == HELM and self.change.currentData() == CHART
        image = "" if chart else (self.image.currentData() or "")
        self.plan_requested.emit(image, self.tag.text().strip(), self.source.text().strip())

    def show_running(self) -> None:
        """The change is made, the app waits for the rollout."""
        self.summary.setText(tr("Carried out. Waiting for the rollout…"))
        self.stop.setVisible(True)
        self._busy = True
        self._update_buttons()

    def show_finished(self, end: DirectEnd) -> None:
        self.stop.setVisible(False)
        self.summary.setText(end_text(end))
        self.plan = None
        self.show_busy(False)

    def show_busy(self, busy: bool, text: str = "") -> None:
        self._busy = busy
        if text:
            self.summary.setText(text)
        self._update_buttons()

    def show_plan(self, plan: ImagePlan | DirectPlan, preflight: MergePreflight | None) -> None:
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
        source = self.way != HELM or bool(self.source.text().strip())
        self.make.setEnabled(not busy and bool(self.tag.text().strip()) and source)
        self.again.setEnabled(not busy and self.plan is not None and self.plan.executable)
        self.approve.setEnabled(not busy and self._ready())
        self.link.setVisible(self._url.startswith(("https://", "http://")))

    def _open_link(self) -> None:
        if self._url.startswith(("https://", "http://")):
            QDesktopServices.openUrl(QUrl(self._url))


def plan_text(plan: ImagePlan | DirectPlan) -> str:
    """What the plan does, in a few lines."""
    if plan.problem:
        return tr("No change possible: {reason}", reason=say(plan.problem))
    if isinstance(plan, DirectPlan):
        return _direct_text(plan)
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
        # Counted per vulnerability and package. A name is shown once.
        if names := list(dict.fromkeys(v.id for v in plan.fixed)):
            lines.append(", ".join(names[:12]) + (" …" if len(names) > 12 else ""))
    for gap in plan.gaps:
        lines.append(say(gap))
    if plan.clusters:
        lines.append(tr("Also changed by the merge: {names}", names=", ".join(plan.clusters)))
    return "\n".join(lines)


def _direct_text(plan: DirectPlan) -> str:
    lines = [_what(plan)]
    if plan.way == HELM:
        lines.append(
            tr(
                "helm upgrade of {release}, chart {chart} from {source}",
                release=plan.release,
                chart=plan.chart,
                source=plan.source,
            )
        )
    lines.append(tr("Rolls out: {names}", names=", ".join(str(w) for w in plan.workloads) or "-"))
    if plan.compared:
        lines.append(
            tr(
                "Fixed: {fixed}. Remaining: {remaining}. New: {added}.",
                fixed=len(plan.fixed),
                remaining=len(plan.remaining),
                added=len(plan.added),
            )
        )
    lines += [say(gap) for gap in plan.gaps]
    return "\n".join(lines)


def _what(plan: DirectPlan) -> str:
    if plan.change == CHART:
        return tr("Chart {chart}: {old} → {new}", chart=plan.chart, old=plan.image, new=plan.target)
    return tr("{image} → {target}", image=plan.image, target=plan.target)


def end_text(end: DirectEnd) -> str:
    reason = say(end.reason) if end.reason else ""
    if end.state == "done":
        return tr("Done: rolled out, the new version runs.")
    if end.state == "cancelled":
        return tr("Stopped: {reason}", reason=reason)
    return tr("Failed: {reason}", reason=reason)


def direct_rows(records: list[DirectRecord], plans: dict[str, DirectPlan]):
    """Application, change, way, state and time, newest first."""
    for entry in records:
        plan = plans.get(entry.approval.plan)
        if plan is None:
            continue
        yield (
            plan.app,
            _what(plan),
            plan.way,
            direct_state(entry),
            moment(entry.ended_at or entry.approval.approved_at),
        )


def direct_state(entry: DirectRecord) -> str:
    if entry.end:
        reason = say(entry.end.reason) if entry.end.reason else ""
        if entry.end.state == "done":
            return tr("done")
        if entry.end.state == "cancelled":
            return tr("stopped: {reason}", reason=reason)
        return tr("failed: {reason}", reason=reason)
    if entry.applied:
        return tr("carried out, waiting for the rollout")
    if entry.started_at:
        return tr("being carried out")
    return tr("approved")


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
