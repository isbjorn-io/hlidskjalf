# SPDX-License-Identifier: GPL-3.0-only
"""Plans, the approval and running changes, driven through the widgets. No server is asked."""

import datetime as dt
import threading
import uuid

import pytest
from helpers import Store, idle, until
from hlidskjalf import window as windows
from hlidskjalf.changer import Request
from hlidskjalf.changes import PlanDetails, _running_row, run_fraction, run_log, run_text
from hlidskjalf.dialogs import ApprovalDialog, PlanDialog
from hlidskjalf.window import MainWindow
from hlidskjalf_core.change import approval, jobs, preflight, protocol, rollout
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import (
    FOLLOW_UPS,
    Change,
    Check,
    Cve,
    End,
    FollowUp,
    ModuleBlock,
    Plan,
    Preflight,
    Result,
    Skipped,
)
from hlidskjalf_core.cve.models import Finding, Report
from hlidskjalf_core.cve.overview import Entry
from hlidskjalf_core.errors import ChangeError
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.text import Text
from PySide6.QtCore import Qt

KTLS = "CVE-2026-145930"
Checked, Unchecked = Qt.CheckState.Checked, Qt.CheckState.Unchecked


def now():
    return dt.datetime.now(dt.UTC)


def make_plan(host="web1", **values):
    change = Change(action="upgrade", name="openssl", arch="amd64", old="1", new="2")
    base = {"manager": "apt", "scope": "security", "changes": [change], "compared": True}
    return Plan(id=uuid.uuid4().hex, host=host, created_at=now(), **(base | values))


class Servers:
    """What the servers answer. `gate` holds a change back until it is set."""

    def __init__(self):
        self.plans, self.results, self.checked, self.changed = {}, {}, [], []
        self.requests, self.failing, self.follow_ups = [], set(), {}
        self.gate = threading.Event()
        self.gate.set()

    def create(self, workspace, database, host, scope, *, names=(), removals=False, **_):
        self.requests.append((host, scope, sorted(names), removals))
        plan = self.plans.get(host) or make_plan(host)
        if isinstance(plan, Exception):
            raise plan
        plan = plan.model_copy(update={"id": uuid.uuid4().hex})
        database.add_plan(plan.id, host, plan.created_at, plan.model_dump(mode="json"))
        return plan

    def check(self, workspace, database, plan, **_):
        self.checked.append(plan.host)
        found = self.results.get(plan.host, {})
        checks = [
            Check(name=n, result=found.get(n, Result.PASSED), text=Text("Something about it."))
            for n in plan.checks
        ]
        return Preflight(plan=plan.id, host=plan.host, checked_at=now(), checks=checks)

    def run(self, workspace, database, given, host, fresh, on_status, *, cancel, **_):
        name = uuid.uuid4().hex
        plan = approval.plan_for(workspace, database, given, host, fresh)
        assert database.add_job(name, host, now(), {"plan": plan.id}, given)
        self.changed.append(host)
        status = jobs.Status(host, name, "running", output="Setting up openssl\n")
        on_status(status)
        while not self.gate.wait(0.01):
            if cancel.is_set():
                return status
        state = "failed" if host in self.failing else "done"
        status = jobs.Status(host, name, state, output="Setting up openssl\nDone\n")
        on_status(status)
        result = {k: v for k, v in vars(status).items() if k not in ("host", "id")}
        database.finish_job(name, now(), result)
        return status

    def resume(self, workspace, database, on_status, **_):
        for name, host in database.open_jobs():
            status = jobs.Status(host, name, "done", output="Done\n")
            on_status(status)
            result = {k: v for k, v in vars(status).items() if k not in ("host", "id")}
            database.finish_job(name, now(), result)

    def follow_up(self, workspace, database, plan, before, *, rebooted, **_):
        found = self.follow_ups.get(plan.host, {})
        checks = [
            Check(name=n, result=found.get(n, Result.PASSED), text=Text("Something about it."))
            for n in FOLLOW_UPS
        ]
        return FollowUp(
            plan=plan.id, host=plan.host, checked_at=now(), rebooted=rebooted, checks=checks
        )


@pytest.fixture
def servers(monkeypatch):
    found = Servers()
    monkeypatch.setattr(plans, "create", found.create)
    monkeypatch.setattr(preflight, "check", found.check)
    monkeypatch.setattr(jobs, "run", found.run)
    monkeypatch.setattr(jobs, "resume", found.resume)
    monkeypatch.setattr(rollout.followup, "check", found.follow_up)
    return found


@pytest.fixture
def window(app, tmp_path, servers):
    registry = Registry(tmp_path / "data")
    for folder, name, production in (("test", "Test", False), ("prod", "Kunde", True)):
        created = registry.create(tmp_path / folder, name, production=production)
        created.hosts_file.write_text("all:\n  hosts:\n    web1:\n    web2:\n    web3:\n")
    window = open_window(app, registry, tmp_path / "test")
    yield window
    servers.gate.set()
    window._confirm_leaving = lambda names: True
    window.close()


def open_window(app, registry, root):
    window = MainWindow(registry, Store())
    window.show_message = lambda *args, **_: pytest.fail(str(args))
    go_to(app, window, root)
    return window


def go_to(app, window, root):
    window.open_workspace(root)
    until(app, lambda: idle(window) and settled(window) and window.page.hosts)


def board(window):
    return window.changer.board(window.workspace)


def settled(window):
    return not board(window).working and not board(window).running and not window._reading.busy


def planned(app, window, *hosts, **request):
    window.plan(list(hosts), Request(**request))
    until(app, lambda: settled(window))


def column(table, number):
    return [table.item(row, number).text() for row in range(table.rowCount())]


def answer(monkeypatch, fill=lambda dialog: None, accept=True):
    """Fill in the approval dialog as a user would. Returns the dialogs that appeared."""
    seen = []

    class Answered(ApprovalDialog):
        def exec(self):
            seen.append(self)
            fill(self)
            if accept:
                assert self.ok.isEnabled()
            return accept

    monkeypatch.setattr(windows, "ApprovalDialog", Answered)
    return seen


# --- planning -----------------------------------------------------------------


def test_from_the_selected_server_to_a_checked_plan(app, window, servers, monkeypatch):
    dialogs = []

    class Accepted(PlanDialog):
        def exec(self):
            dialogs.append(self)
            return True

    monkeypatch.setattr(windows, "PlanDialog", Accepted)
    window.page.table.selectRow(1)
    window.page.plan.click()
    until(app, lambda: board(window).plans and settled(window))
    assert dialogs[0].hosts() == ["web2"]
    assert servers.requests == [("web2", "security", [], False)] and servers.checked == ["web2"]
    view = window.page.plans
    assert window.page.tabs.currentWidget() is view
    assert window.page.tabs.tabText(4) == "Plans (1)"
    assert [view.table.item(0, n).text() for n in range(4)] == [
        "web2",
        "Packages: 1",
        "fixed 0, after a reboot 0, open 0",
        "passed",
    ]
    assert view.table.item(0, 0).checkState() is Checked
    assert view.table.item(0, 4).checkState() is Unchecked, "a reboot is never preselected"
    assert view.approve.isEnabled() and not servers.changed


def test_order_ticks_and_discarding(app, window, servers):
    planned(app, window, "web1", "web2", "web3")
    view = window.page.plans
    order = column(view.table, 0)
    assert sorted(order) == ["web1", "web2", "web3"]
    view.table.selectRow(2)
    assert not view.down.isEnabled()
    view.up.click()
    assert column(view.table, 0) == [order[0], order[2], order[1]]
    assert view.selected() == order[2], "the selection moves along"
    view.table.item(0, 0).setCheckState(Unchecked)
    view.table.item(1, 4).setCheckState(Checked)
    assert board(window).chosen() == [order[2], order[1]]
    assert board(window).reboots == {order[2]}
    planned(app, window, order[2])
    assert board(window).reboots == set(), "the tick belonged to the plan before"
    view.table.selectRow(0)
    view.discard.click()
    assert order[0] not in column(view.table, 0)
    window.changer.load(window.workspace)
    until(app, lambda: not window.changer.busy(window.workspace))
    assert order[0] not in board(window).plans


def test_a_failed_plan_and_a_blocked_server(app, window, servers):
    servers.plans["web1"] = ChangeError("There is no data from {host} yet.", host="web1")
    servers.results["web2"] = {"lock": Result.BLOCKED, "backup": Result.WARNING}
    servers.plans["web3"] = make_plan("web3", changes=[], problem="unreachable: timed out")
    planned(app, window, "web1", "web2", "web3")
    view = window.page.plans
    rows = {view.table.item(r, 0).text(): r for r in range(view.table.rowCount())}
    assert "no data from web1" in view.table.item(rows["web1"], 5).text()
    assert view.table.item(rows["web2"], 3).text() == "blocked: Lock"
    assert "not possible" in view.table.item(rows["web3"], 1).text()
    assert not view.approve.isEnabled() and "web2" in view.note.text()
    view.table.selectRow(rows["web2"])
    assert "blocked" in column(view.details.checks, 1)
    view.table.item(rows["web2"], 0).setCheckState(Unchecked)
    assert not view.approve.isEnabled(), "nothing is left"


def test_plans_come_back_after_a_restart_without_their_checks(app, window, servers, tmp_path):
    planned(app, window, "web1")
    servers.checked.clear()
    again = open_window(app, window.registry, tmp_path / "test")
    view = again.page.plans
    assert column(view.table, 0) == ["web1"] and column(view.table, 3) == ["not checked"]
    assert view.approve.isEnabled(), "it is checked before the approval"
    again.close()


def test_details_show_removals_first(app):
    details = PlanDetails()
    changes = [
        Change(action="upgrade", name="a", arch="amd64", old="1", new="2", origin="Debian"),
        Change(action="remove", name="z", arch="amd64", old="1"),
    ]
    plan = make_plan(
        changes=changes,
        skipped=[Skipped(name="held", reason="held")],
        fixed=[Cve(id="CVE-1", package="a", severity="HIGH")],
        after_reboot=[Cve(id="CVE-2", package="kernel")],
        remaining=[Cve(id="CVE-3", package="b", reason="no_update", accepted="Testsystem")],
        refresh_problem="no network",
    )
    details.show_plan(plan)
    assert column(details.packages, 0) == ["z", "a", "held"]
    assert column(details.packages, 1) == ["will be removed", "update", "not updated"]
    assert details.packages.item(0, 0).background().color().name() == "#f9dedc"
    assert column(details.cves, 3) == [
        "fixed",
        "fixed after a reboot",
        "stays open: no update yet, risk accepted: Testsystem",
    ]
    assert "no network" in details.notes.text() and "1 vulnerabilities" in details.notes.text()
    assert not details.isTabVisible(3) and not details.isTabVisible(4)
    details.show_plan(None)
    assert details.packages.rowCount() == 0 and not details.isTabVisible(2)


# --- choosing -----------------------------------------------------------------


def test_choices_for_a_vulnerability(app):
    dialog = PlanDialog(
        ["a", "b", "c"],
        ["a", "b"],
        packages={"a": ["libssl3"], "b": ["openssl-libs"]},
        blocks={"tls": {"b": [KTLS]}},
        unblocks={"tls": ["c"]},
        cve=KTLS,
    )
    buttons = {button.text(): button for button, _, _ in dialog._options}
    assert dialog.request() == Request() and dialog.hosts() == ["a", "b"]
    buttons["Only the packages of this vulnerability"].click()
    assert dialog.request().names == {"a": ["libssl3"], "b": ["openssl-libs"]}
    dialog.own.click()
    assert not dialog.ok.isEnabled()
    dialog.names.setText("nginx, curl")
    dialog.removals.click()
    assert dialog.request() == Request(
        scope="packages", names={"a": ["nginx", "curl"], "b": ["nginx", "curl"]}, removals=True
    )
    buttons[f"Block the kernel module tls until there is a fix ({KTLS})"].click()
    assert dialog.hosts() == ["b"], "only where it is offered"
    assert dialog.request() == Request(action="block", module="tls")
    buttons["Remove the block of the kernel module tls"].click()
    assert dialog.hosts() == [] and not dialog.ok.isEnabled()


def test_without_an_update_the_workaround_is_suggested(app):
    values = {"blocks": {"tls": {"a": [KTLS]}}, "cve": KTLS, "unfixed": True}
    assert PlanDialog(["a"], ["a"], **values).request().action == "block"


def test_the_dialog_gets_what_the_servers_have(app, window, monkeypatch):
    dialogs = []

    class Rejected(PlanDialog):
        def exec(self):
            dialogs.append(self)
            return False

    monkeypatch.setattr(windows, "PlanDialog", Rejected)
    kernel = Finding(id=KTLS, package="linux", installed="1", packages=["linux-image-1"])
    image = kernel.model_copy(update={"image": "app:1"})
    window.page.show_report("web2", Report(findings=[kernel]))
    window._ask_plan(Entry(kernel, where=[("web2", kernel), ("web3", image)]))
    assert dialogs[0].hosts() == ["web2"], "an image is not updated on the server"
    assert dialogs[0].request() == Request(action="block", module="tls")
    fixed = kernel.model_copy(update={"fixed": "2"})
    window._ask_plan(Entry(fixed, where=[("web2", fixed)]))
    assert dialogs[1].request() == Request()
    texts = [button.text() for button, _, _ in dialogs[1]._options]
    assert "Only the packages of this vulnerability" not in texts, "kernels are new packages"


# --- approving ----------------------------------------------------------------


def test_the_approval_shows_everything_that_speaks_against_it(app, window):
    removed = Change(action="remove", name="oldlib", arch="amd64", old="1")
    plan = make_plan(changes=[removed])
    checks = [
        Check(name="backup", result=Result.WARNING, text=Text("No backup is known.")),
        Check(name="services", result=Result.PASSED, text=Text("Fine.")),
    ]
    checked = Preflight(plan=plan.id, host="web1", checked_at=now(), checks=checks)
    production = window.registry.open(window.workspace.root.parent / "prod")
    dialog = ApprovalDialog(production, [plan], {"web1": checked}, {"web1"})
    text = "\n".join(
        label.text() for label in dialog.findChildren(windows.QWidget) if hasattr(label, "text")
    )
    for part in ("No backup is known.", "restarted afterwards", "cannot undo", "PRODUCTION"):
        assert part in text
    assert "Fine." not in text
    assert not dialog.ok.isEnabled() and not dialog.ok.isDefault()
    dialog.confirmation.setText("Kunde")
    assert not dialog.ok.isEnabled(), "the removal is not confirmed"
    dialog.boxes["web1"]["oldlib"].click()
    assert dialog.ok.isEnabled() and dialog.removals() == {"web1": ["oldlib"]}
    dialog.confirmation.setText("kunde")
    assert not dialog.ok.isEnabled()


def test_a_change_through_two_workspaces(app, window, servers, monkeypatch, tmp_path):
    """It goes on and stays visible while another workspace is open."""
    planned(app, window, "web1", "web2")
    servers.gate.clear()
    seen = answer(monkeypatch)
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and board(window).run.outputs)
    assert len(seen) == 1 and not window.runs.isHidden()
    view = window.page.plans
    assert not view.plan.isEnabled() and not window.page.plan.isEnabled()
    first = board(window).run.hosts[0]
    view.running.selectRow(0)
    assert view.details.output.toPlainText() == "Setting up openssl\n"
    monitor, steps = view.monitor, view.monitor.log.toPlainText().splitlines()
    assert not monitor.isHidden() and 0 < monitor.bar.value() < 1000
    assert [line[10:] for line in steps[:3]] == [
        f"{first}: checking",
        f"{first}: checked",
        f"{first}: being changed",
    ]
    assert steps[3:] == ["    Setting up openssl"]
    assert window.runs.rows[window.workspace.id].bar.value() == monitor.bar.value()

    test_run = board(window).run
    window._leave()
    assert not window.runs.isHidden(), "also on the start page"
    window.open_workspace(tmp_path / "prod")
    until(app, lambda: idle(window) and window.page.hosts)
    assert column(window.page.plans.table, 0) == []
    planned(app, window, "web3")
    answer(monkeypatch, lambda dialog: dialog.confirmation.setText("Kunde"))
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and board(window).run.outputs)
    assert len(servers.changed) == 2
    assert len(window.runs.rows) == 2
    texts = [row.text.text() for row in window.runs.rows.values()]
    assert texts[0].startswith(f"Test: {first} (1 of 2)")
    assert texts[1].startswith("Kunde [PRODUCTION]: web3 (1 of 1)")

    servers.gate.set()
    until(app, lambda: test_run.finished and settled(window))
    assert sorted(servers.changed) == ["web1", "web2", "web3"]
    assert "All servers are finished" in window.runs.rows[window.workspace.id].text.text()
    monitor = window.page.plans.monitor
    until(app, lambda: monitor.bar.value() == 1000)
    assert "All servers are finished" in monitor.log.toPlainText().splitlines()[-1]
    assert window.runs.rows[window.workspace.id].bar.isHidden()
    log = window.page.protocol
    until(app, lambda: log.table.rowCount() == 1 and not window._reading.busy)
    assert column(log.table, 2) == ["web3"] and column(log.servers, 1) == ["carried out"]
    assert column(log.servers, 3) == ["passed"]
    assert "Done" in log.details.output.toPlainText()
    assert column(window.page.plans.table, 0) == [], "a started plan is used up"

    planned(app, window, "web1")
    window.page.plans.approve.click()
    until(app, lambda: log.table.rowCount() == 2 and settled(window))
    assert log.table.currentRow() == 0 and log.server().host == "web1", "the newest one"

    window.runs.rows[test_run.workspace.id].open.click()
    assert window.workspace.config.name == "Test"
    window.runs.rows[test_run.workspace.id].dismiss.click()
    assert test_run.workspace.id not in window.runs.rows


def test_the_first_failure_stops_and_is_explained(app, window, servers, monkeypatch):
    planned(app, window, "web1", "web2")
    first, second = board(window).plans
    servers.follow_ups[first] = {"services": Result.FAILED}
    answer(monkeypatch)
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and settled(window))
    run = board(window).run
    assert servers.changed == [first] and run.end.state == "failed"
    assert _running_row(run, first)[1] == "failed" and _running_row(run, second)[1] == "not started"
    assert run_text(run).endswith("not everything is fine: Something about it.")
    assert list(board(window).plans) == [second], "it was not used"
    until(app, lambda: window.page.protocol.records)
    assert column(window.page.protocol.servers, 1) == ["carried out", "not started"]


def test_stopping_finishes_the_current_server(app, window, servers, monkeypatch):
    planned(app, window, "web1", "web2")
    servers.gate.clear()
    answer(monkeypatch)
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and board(window).run.outputs)
    row = window.runs.rows[window.workspace.id]
    row.stop.click()
    assert not row.stop.isEnabled() and "No further server" in row.text.text()
    servers.gate.set()
    until(app, lambda: settled(window))
    assert len(servers.changed) == 1 and board(window).run.end.state == "cancelled"


def test_old_checks_are_repeated_before_the_approval(app, window, servers, monkeypatch):
    planned(app, window, "web1", "web2")
    found = board(window).preflight("web1")
    found.checked_at = now() - dt.timedelta(minutes=12)
    servers.checked.clear()
    seen = answer(monkeypatch, accept=False)
    window.page.plans.approve.click()
    until(app, lambda: seen)
    assert servers.checked == ["web1"] and board(window).preflight("web1") is not found
    servers.results["web2"] = {"lock": Result.BLOCKED}
    board(window).preflight("web2").checked_at = now() - dt.timedelta(minutes=12)
    window.page.plans.approve.click()
    until(app, lambda: len(servers.checked) == 2 and settled(window))
    assert len(seen) == 1 and not window.page.plans.approve.isEnabled()


def test_a_wrong_approval_changes_nothing(app, window, servers, monkeypatch, tmp_path):
    """The core decides, not the dialog."""
    go_to(app, window, tmp_path / "prod")
    planned(app, window, "web1")
    window.changer.start(window.workspace, ["web1"], "falsch", {})
    until(app, lambda: board(window).run and settled(window))
    assert servers.changed == [] and "its name has to be typed" in run_text(board(window).run)
    assert list(board(window).plans) == ["web1"]


# --- closing and resuming -----------------------------------------------------


def test_closing_the_app_and_finding_the_result_later(app, window, servers, monkeypatch, tmp_path):
    planned(app, window, "web1", "web2")
    servers.gate.clear()
    answer(monkeypatch)
    window.show()
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and board(window).run.outputs)
    asked = []
    window._confirm_leaving = lambda names: asked.append(names)
    window.close()
    assert asked == [["Test"]] and window.isVisible()
    window._confirm_leaving = lambda names: True
    window.close()
    assert not window.isVisible()

    again = MainWindow(window.registry, Store())
    again.resume_changes()
    until(app, lambda: again.changer.runs and again.changer.runs[0].finished)
    run = again.changer.runs[0]
    assert run.resumed and not run.left and "Its result is in the log" in run_text(run)
    assert len(servers.changed) == 1, "the other server does not begin by itself"
    with window.registry.database(run.workspace) as database:
        record = protocol.records(database)[0]
    assert [server.state for server in record.servers] == ["done", "untouched"]
    assert record.servers[0].follow_up.passed
    again.close()


def test_an_unknown_end_stays_visible(app, window, servers, monkeypatch, tmp_path):
    with window.registry.database(window.workspace) as database:
        database.add_job("job", "web1", now(), {"plan": "x"}, "approval")
    monkeypatch.setattr(jobs, "resume", lambda *_, **__: [])
    go_to(app, window, tmp_path / "test")
    row = window.runs.rows[window.workspace.id]
    until(app, lambda: board(window).run.finished)
    assert "still unknown" in row.text.text() and not row.look.isHidden()
    monkeypatch.setattr(jobs, "resume", servers.resume)
    row.look.click()
    until(app, lambda: not window.changer.busy(window.workspace) and not board(window).run.left)
    assert row.look.isHidden()


def test_a_workspace_in_use_is_not_deleted(app, window, servers, monkeypatch):
    planned(app, window, "web1")
    servers.gate.clear()
    answer(monkeypatch)
    window.page.plans.approve.click()
    until(app, lambda: board(window).run and board(window).run.outputs)
    messages = []
    window.show_message = lambda *args, **_: messages.append(args)
    window._ask_delete()
    assert "being worked on" in messages[0][1]


def test_a_block_in_words(app):
    module = ModuleBlock(name="tls", cves=[KTLS])
    details = PlanDetails()
    details.show_plan(make_plan(action="block", changes=[], modules=[module]))
    assert "takes effect after a reboot" in details.notes.text()
    assert not details.isTabVisible(1)


def test_the_log_tells_what_happened_to_the_node(app):
    from hlidskjalf.changes import _node_notes
    from hlidskjalf_core.nodes.models import Drained, NodeRef

    ref = NodeRef(cluster="drei", cluster_id="7", node="k1", nodes=3)
    at = dt.datetime(2026, 3, 1, 9, 30, tzinfo=dt.UTC)
    server = protocol.ServerRecord("k1", "p", None)
    assert _node_notes(server) == [], "a server that is no node"
    server.node, server.drained, server.cordoned_at = ref, Drained(), at
    first, still = _node_notes(server)
    assert first.startswith("Node k1 in drei cordoned and drained: ")
    assert still == "The node is still cordoned."
    server.uncordoned_at = at
    assert _node_notes(server)[1].startswith("Node uncordoned, its pods run again: ")
    server.drained = Drained(was_cordoned=True)
    assert _node_notes(server)[1] == "The node was cordoned before and stays so."
    server.drained = Drained(skipped=True)
    assert _node_notes(server) == ["Only node of drei: there was no drain."]


def test_progress_and_log_of_a_run(app, tmp_path):
    from hlidskjalf.changer import Run
    from hlidskjalf_core.registry import Registry as Reg

    workspace = Reg(tmp_path / "d").create(tmp_path / "ws", "Test", production=False)
    run = Run(workspace, ["a", "b"])
    assert run_fraction(run) == 0
    at = dt.datetime(2026, 12, 23, 11, 0, tzinfo=dt.UTC)
    run.current = "a"
    run.progress["a"] = rollout.Progress("a", "updating")
    run.steps = [(at, "a", "checking"), (at, "a", "updating")]
    halfway = run_fraction(run)
    assert 0 < halfway < 0.5
    assert run_log(run).splitlines()[-1] == "    (no output yet)"
    run.outputs["a"] = "line 1\nline 2\n"
    run.steps.append((at, "a", "rebooting"))
    run.progress["a"] = rollout.Progress("a", "rebooting")
    assert run_fraction(run) > halfway
    assert run_log(run).splitlines()[2:] == [
        "    line 1",
        "    line 2",
        f"{at.astimezone():%H:%M:%S}  a: restarting",
    ]
    run.current = "b"
    run.progress["b"] = rollout.Progress("b", "checking")
    assert 0.5 < run_fraction(run) < 1
    run.finished, run.end = True, End(state="done")
    assert run_fraction(run) == 1
