# SPDX-License-Identifier: GPL-3.0-only
"""Queries and credentials in the window. Only the servers and the keyring are replaced."""

import threading

import pytest
from helpers import Store, idle, until
from hlidskjalf.dialogs import CredentialsDialog
from hlidskjalf.states import area_title, describe
from hlidskjalf.window import MainWindow
from hlidskjalf_core.collect import runner
from hlidskjalf_core.cve import service as cve
from hlidskjalf_core.cve.models import Finding, Gap, Report
from hlidskjalf_core.errors import CveError
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.rating.rules import RULES
from hlidskjalf_core.registry import Registry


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
    # Python also lists the threads of Qt's pools, as dummies that outlive earlier tests.
    own = [t for t in threading.enumerate() if not isinstance(t, threading._DummyThread)]
    assert own == [threading.main_thread()] and not window._clock.isActive()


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
        assert area_title(name) != name


def test_a_registry_login_needs_registry_user_and_password(app):
    import json

    dialog = CredentialsDialog([Host("web1")])
    dialog.show()
    saved = []
    dialog.save_requested.connect(lambda *found: saved.append(found))
    assert not dialog.registry.isVisible() and dialog.scope.isVisible()
    dialog.kind.setCurrentIndex(dialog.kind.findData("registry"))
    assert dialog.registry.isVisible() and not dialog.scope.isVisible()
    dialog.password.setText("geheim")
    assert not dialog.save.isEnabled()
    dialog.registry.setText("ghcr.io/team")
    dialog.username.setText("bot")
    assert not dialog.save.isEnabled(), "a registry, not a repository"
    dialog.registry.setText(" GHCR.io ")
    dialog.save.click()
    ((name, value),) = saved
    assert name == "registry:ghcr.io" and json.loads(value) == {
        "username": "bot",
        "password": "geheim",
    }
    assert dialog.password.text() == ""
    dialog.show_entries([name], [])
    assert dialog.list.item(0).text() == "Registry login: ghcr.io"
    dialog.hide()


def test_a_gitlab_token_is_named_after_the_server_of_the_repositories(app):
    import json

    dialog = CredentialsDialog([])
    dialog.show()
    saved = []
    dialog.save_requested.connect(lambda *found: saved.append(found))
    dialog.kind.setCurrentIndex(dialog.kind.findData("gitlab"))
    assert dialog.address.isVisible() and not dialog.username.isVisible()
    assert dialog.form.labelForField(dialog.password).text() == "Token:"
    dialog.registry.setText("git.example.org")
    dialog.password.setText("glpat-geheim")
    dialog.address.setText("git.example.org:8443")
    assert not dialog.save.isEnabled(), "an address starts with https://"
    dialog.address.setText("https://api.example.org/gitlab")
    dialog.save.click()
    ((name, value),) = saved
    assert name == "gitlab:git.example.org"
    assert json.loads(value) == {
        "token": "glpat-geheim",
        "address": "https://api.example.org/gitlab",
    }
    dialog.show_entries([name], [])
    assert dialog.list.item(0).text() == "GitLab token: git.example.org"
    dialog.kind.setCurrentIndex(dialog.kind.findData("registry"))
    assert dialog.form.labelForField(dialog.password).text() == "Password:"
    dialog.hide()


def test_clusters_are_matched_with_the_logins_of_the_workspace(app, window, servers, monkeypatch):
    from hlidskjalf_core.cluster import clusters
    from hlidskjalf_core.cluster.clusters import Cluster
    from hlidskjalf_core.credentials import login_value

    until(app, lambda: servers.rounds and idle(window))
    clusters.add(window.workspace, Cluster(name="prod", kubeconfig="k", context="c", id="7"))
    window.save_credential("registry:ghcr.io", login_value("bot", "geheim"))
    until(app, lambda: idle(window))
    seen = []
    finding = Finding(
        id="CVE-9", package="musl", packages=["musl"], installed="1", severity="HIGH",
        fixed="2", image="ghcr.io/a/b:1", platform="linux/arm64", apps=["shop/web"],
    )  # fmt: skip

    def check(database, hosts, *, clusters, logins, on_cluster_report, **_):
        seen.append(([c.name for c in clusters], logins("ghcr.io/a/b@sha256:1"), logins("nginx")))
        on_cluster_report("prod", Report(findings=[finding], about="7"))
        on_cluster_report("prod", Report(about="another cluster"))

    monkeypatch.setattr(cve, "check", check)
    window.reload()
    until(app, lambda: window.page.clusters.clusters and idle(window))
    window.check()
    until(app, lambda: seen and idle(window))
    ((names, login, none),) = seen
    assert names == ["prod"] and (login.username, login.password) == ("bot", "geheim")
    assert none is None
    view = window.page.cves
    until(app, lambda: view.all)
    view.table.selectRow(0)
    row = [view.where.item(0, column).text() for column in range(4)]
    assert row[:2] == ["Cluster prod: shop/web", "musl (ghcr.io/a/b:1, linux/arm64)"]
    assert view.server.findData("Cluster prod") > 0
    # Images are replaced where they come from: in a cluster by merge request.
    asked = []
    window.page.clusters.merge_requested.connect(lambda *found: asked.append(found))
    assert view.plan.isEnabled()
    view.plan.click()
    assert asked == [("prod", "shop/web")]
    # The report about another cluster of this name came last, but does not count.
    assert window.page.clusters.reports["prod"].findings == [finding]
