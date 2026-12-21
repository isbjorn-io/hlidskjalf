# SPDX-License-Identifier: GPL-3.0-only
"""Queries and credentials in the window. Only the servers and the keyring are replaced."""

import threading
import time

import pytest
from hlidskjalf.dialogs import CredentialsDialog
from hlidskjalf.states import _title, describe
from hlidskjalf.window import MainWindow
from hlidskjalf_core.collect import runner
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Finding, Gap, Report
from hlidskjalf_core.errors import CveError, SecretsUnavailable
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.rating.rules import RULES, Rating
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.registry import Registry


class Store(dict):
    broken = False

    def names(self, workspace_id):
        return {name for owner, name in self if owner == workspace_id}

    def get(self, workspace_id, name):
        if self.broken:
            raise SecretsUnavailable("The desktop keyring is locked.")
        return super().get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self[workspace_id, name] = value

    def delete(self, workspace_id, name):
        self.pop((workspace_id, name), None)


class Servers:
    """Answers like runner.collect. `hold` keeps a round running until it is cancelled."""

    def __init__(self):
        self.rounds, self.hold = [], False

    def __call__(self, workspace, hosts, on_result, *, credentials, cancel):
        self.rounds.append((list(hosts), credentials))
        for host in hosts:
            if host.startswith("bad"):
                on_result(runner.unreachable(host, "ssh_refused", "<b>refused</b>"))
            else:
                probes = {"memory": {"status": "ok", "data": {"used_percent": 40}}}
                document = {"schema_version": 1, "probe_mode": "full", "probes": probes}
                on_result(runner.Result(host, document))
        if self.hold:
            assert cancel.wait(20)
            on_result(runner.unreachable(hosts[0], "dns", "too late"))


def until(app, condition, seconds=20):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        app.processEvents()
        time.sleep(0.005)


@pytest.fixture
def servers(monkeypatch):
    servers = Servers()
    monkeypatch.setattr(runner, "collect", servers)
    return servers


@pytest.fixture
def window(app, tmp_path, servers):
    registry = Registry(tmp_path / "data")
    root = tmp_path / "ws"
    registry.create(root, "Beispiel", production=False).hosts_file.write_text(
        "all:\n  hosts:\n    bad1:\n    web1:\n"
    )
    window = MainWindow(registry, Store())
    window.show_message = lambda *args, **_: pytest.fail(str(args))
    window.open_workspace(root)
    yield window
    window.close()


def idle(window):
    return not window.background.busy and not window.collector.running


def cell(window, row, column):
    return window.page.table.item(row, column).text()


def test_opening_queries_the_servers_and_shows_the_reason(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    assert cell(window, 0, 2) == "no data: connection refused" and cell(window, 0, 4)
    assert window.page.table.item(0, 2).toolTip() == "&lt;b&gt;refused&lt;/b&gt;"
    assert cell(window, 1, 2).startswith("reachable, incomplete")
    assert "bad1" not in window.page.table.item(1, 2).toolTip()


def test_the_last_state_is_shown_after_reopening(app, window, servers, monkeypatch):
    until(app, lambda: servers.rounds and idle(window))
    monkeypatch.setattr(runner, "collect", lambda *_, **__: None)
    window.close_workspace()
    window.open_workspace(window.registry.entries()[0].root)
    until(app, lambda: idle(window))
    assert "connection refused" in cell(window, 0, 2)


def test_queries_repeat_after_the_interval(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    for _ in range(14):
        window._minute_passed()
    assert not window.collector.running
    window._minute_passed()
    until(app, lambda: len(servers.rounds) == 2 and idle(window))


def test_a_running_query_can_be_stopped_and_does_not_block_anything(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    servers.hold = True
    window.page.refresh.click()
    until(app, lambda: len(servers.rounds) == 2)
    assert window.page.cancel.isEnabled() and not window.page.refresh.isEnabled()
    window.add_host(Host("new"))
    until(app, lambda: len(window.page.hosts) == 3)
    window.page.cancel.click()
    until(app, lambda: idle(window))
    assert "refused" in cell(window, 0, 2), "nothing from after the cancellation"
    assert window.page.refresh.isEnabled()


def test_closing_a_workspace_stops_its_query(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    servers.hold = True
    window.refresh()
    until(app, lambda: len(servers.rounds) == 2)
    window.close_workspace()
    until(app, lambda: not window.collector.running)
    assert threading.active_count() < 10 and not window._clock.isActive()


def test_passwords_go_to_the_keyring_and_to_the_query(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    window._ask_credentials()
    dialog = window._credentials_dialog
    assert not dialog.save.isEnabled()
    dialog.kind.setCurrentIndex(1)
    dialog.scope.setCurrentIndex(dialog.scope.findText("Server web1"))
    dialog.password.setText("streng-geheim")
    dialog.save.click()
    assert dialog.password.text() == ""
    until(app, lambda: dialog.list.count() == 1)
    assert dialog.list.item(0).text() == "sudo password: Server web1"
    assert list(window.secrets.values()) == ["streng-geheim"]
    until(app, lambda: idle(window))

    window.refresh()
    until(app, lambda: len(servers.rounds) == 2 and idle(window))
    assert servers.rounds[1][1]["web1"].sudo == "streng-geheim"

    window.secrets.broken = True
    window.refresh()
    until(app, lambda: not window.page.refresh_problem.isHidden())
    assert "keyring is locked" in window.page.refresh_problem.text()
    window.secrets.broken = False

    dialog.list.setCurrentRow(0)
    dialog.remove.click()
    until(app, lambda: dialog.list.count() == 0)
    assert not window.secrets and window.workspace.config.secrets == []


def test_entries_missing_on_this_computer_are_marked(app):
    dialog = CredentialsDialog([Host("web1", groups=("web",))])
    dialog.show_entries(["ssh:group:web", "ssh:all", "registry"], ["ssh:all"])
    texts = [dialog.list.item(row).text() for row in range(3)]
    assert texts[0] == "SSH password: Group web"
    assert texts[1] == "SSH password: All servers – missing on this computer"
    assert texts[2] == "registry"


def test_never_queried():
    assert describe(None) == ("not queried yet", "")


def test_vulnerabilities_follow_every_query_and_download_only_on_request(
    app, window, servers, monkeypatch
):
    until(app, lambda: servers.rounds and idle(window))
    checks = []

    def check(database, hosts, *, on_report, download, **_):
        checks.append(download)
        finding = {"id": "CVE-1", "package": "<b>", "installed": "1", "severity": "CRITICAL"}
        gap = Gap("The image {image} was not examined yet.", image="x")
        on_report("web1", Report(findings=[Finding(**finding)], gaps=[gap]))

    monkeypatch.setattr(cve, "check", check)
    window.refresh()
    until(app, lambda: len(checks) == 1 and idle(window))
    assert cell(window, 1, 3) == "critical 1, high 0, not checked 1"
    assert cell(window, 0, 3) == "not checked yet"
    details = window.page.table.item(1, 3).toolTip()
    assert "CVE-1 &lt;b&gt;: no update yet" in details
    assert "Not checked: The image x was not examined yet." in details
    window.page.check.click()
    until(app, lambda: len(checks) == 2 and idle(window))
    assert checks == [False, True] and len(servers.rounds) == 2

    def broken(*_, **__):
        raise CveError("Trivy was not found.")

    monkeypatch.setattr(cve, "check", broken)
    window.refresh()
    until(app, lambda: not window.page.refresh_problem.isHidden())
    assert "Trivy was not found." in window.page.refresh_problem.text()
    assert "refused" in cell(window, 0, 2), "the state of the servers is still shown"


def test_the_rating_names_reasons_and_follows_the_thresholds(app, window, servers):
    until(app, lambda: servers.rounds and idle(window))
    assert cell(window, 0, 1).startswith("red 1, unknown")
    details = window.page.table.item(0, 1).toolTip()
    assert "Reachability (red): The server does not answer" in details
    assert details.count("There is no current data.") == 1, "same reasons share a line"
    assert not window.page.table.item(0, 1).icon().isNull()

    file = window.workspace.root / "workspace.yaml"
    before = cell(window, 1, 1)
    file.write_text(file.read_text() + "thresholds:\n  memory_percent: {yellow: 0, red: 0}\n")
    until(app, lambda: cell(window, 1, 1) != before)
    assert "Memory (red)" in window.page.table.item(1, 1).toolTip()


def test_every_rule_has_a_title(app):
    for name in RULES:
        assert _title(Rating(name, Level.GREEN))
