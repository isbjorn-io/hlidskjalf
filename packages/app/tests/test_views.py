# SPDX-License-Identifier: GPL-3.0-only

import pytest
from helpers import Store, idle, until
from hlidskjalf.dialogs import SettingsDialog
from hlidskjalf.views import CveView, ServerDetails
from hlidskjalf.window import MainWindow
from hlidskjalf_core import inventory, workspace
from hlidskjalf_core.cve.models import Finding
from hlidskjalf_core.cve.overview import Entry
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.registry import Registry


@pytest.fixture
def window(app, tmp_path):
    registry = Registry(tmp_path / "data")
    root = tmp_path / "ws"
    registry.create(root, "Beispiel", production=True).hosts_file.write_text(
        "all:\n  hosts:\n    web1:\n      ansible_host: 10.0.0.1  # Kommentar\n    web2:\n"
    )
    window = MainWindow(registry, Store())
    window.show_message = lambda *args, **_: pytest.fail(str(args))
    window.open_workspace(root)
    until(app, lambda: idle(window) and window.page.hosts)
    yield window
    window.close()


def finding(cve, severity="HIGH", **more):
    return Finding(id=cve, package="openssl", installed="1", severity=severity, **more)


def test_filters(app):
    view = CveView()
    view.show_servers(["a", "b"])
    entries = [
        Entry(finding("CVE-1", "CRITICAL", exploited=True, fixed="2"), exposed=True),
        Entry(finding("CVE-2", "LOW", title="Buffer overflow")),
        Entry(finding("CVE-3", needs_reboot=True)),
    ]
    for entry, host in zip(entries, ("a", "b", "b"), strict=True):
        entry.where.append((host, entry.finding))
    view.show_entries(entries)

    def shown():
        return [entry.finding.id for entry in view.model.entries]

    assert shown() == ["CVE-1", "CVE-2", "CVE-3"]
    for box, expected in (
        (view.fixable, ["CVE-1", "CVE-3"]),
        (view.exploited, ["CVE-1"]),
        (view.exposed, ["CVE-1"]),
    ):
        box.click()
        assert shown() == expected
        box.click()
    view.severity.setCurrentIndex(2)
    assert shown() == ["CVE-1", "CVE-3"]
    view.severity.setCurrentIndex(0)
    view.server.setCurrentIndex(2)
    assert shown() == ["CVE-2", "CVE-3"]
    view.search.setText("OVERFLOW openssl")
    assert shown() == ["CVE-2"] and "1 of 3" in view.count.text()


def test_details_show_all_servers_and_keep_the_selection(app):
    view = CveView()
    entry = Entry(finding("CVE-2", url="https://example.org/x", title="<b>x</b>"))
    entry.where = [("a", finding("CVE-2", fixed="2")), ("b", finding("CVE-2", needs_reboot=True))]
    view.show_entries([Entry(finding("CVE-1")), entry])
    view.table.selectRow(1)
    assert [view.where.item(row, 3).text() for row in range(2)] == [
        "update to 2",
        "fixed after a reboot",
    ]
    assert not view.link.isHidden() and "<b>x</b>" in view.details.text()
    view.show_entries([entry])
    assert view.selected() is entry
    view.show_entries([Entry(finding("CVE-9", url="file:///etc/passwd"))])
    view.table.selectRow(0)
    assert view.link.isHidden(), "only web addresses are opened"


def test_open_merge_requests_stand_next_to_the_fix(app):
    from hlidskjalf_core.cluster.models import MergeRequest

    view = CveView()
    requests = [
        MergeRequest(repo="r", iid=7, title="Update shop to v2", apps=["a/shop"], changes="shop:2"),
        MergeRequest(repo="r", iid=8, title="Docs", apps=["b/other"]),
    ]
    view.merge_requests = lambda place: requests if place == "Cluster prod" else []
    entry = Entry(finding("CVE-2"))
    found = finding("CVE-2", fixed="2", image="ghcr.io/team/shop:1", apps=["a/shop"])
    entry.where = [("Cluster prod", found), ("Cluster test", found)]
    view.show_entries([entry])
    view.table.selectRow(0)
    assert [view.where.item(row, 3).text() for row in range(2)] == [
        "update to 2\nOpen merge request !7: Update shop to v2",
        "update to 2",
    ]


def test_without_a_selection_there_is_nothing_to_click(app):
    details = ServerDetails()
    details.show_server(None, None, [])
    assert not details.terminal.isEnabled() and not details.exposed.isEnabled()
    details.show_server(Host("a", exposed=True), None, [])
    assert details.terminal.isEnabled() and details.exposed.isChecked()


def test_a_server_that_is_a_node_says_so(app):
    details = ServerDetails()
    details.show_server(Host("a"), None, [], "k1 in drei")
    rows = {
        details.facts.item(r, 0).text(): details.facts.item(r, 1).text()
        for r in range(details.facts.rowCount())
    }
    assert rows["Node"] == "k1 in drei"
    details.show_server(Host("a"), None, [])
    assert not any(
        details.facts.item(r, 0).text() == "Node" for r in range(details.facts.rowCount())
    )


def test_an_open_workspace_shows_all_parts(app, window):
    window.page.table.selectRow(0)
    page = window.page
    assert page.details.title.text() == "web1"
    assert page.details.ratings.rowCount() == 13
    until(app, lambda: page.unchecked.table.rowCount())
    assert "unknown: 2" in page.summary.text()
    assert page.tabs.tabText(3) == f"Not checked ({page.unchecked.table.rowCount()})"
    assert "border" in page.header.styleSheet() and not page.production.isHidden()


def test_marking_a_server_as_exposed(app, window):
    window.page.table.selectRow(0)
    window.page.details.exposed.click()
    until(app, lambda: window.page.hosts[0].exposed and idle(window))
    text = window.workspace.hosts_file.read_text()
    assert "hlid_exposed: true" in text and "# Kommentar" in text
    window.page.table.selectRow(0)
    window.page.details.exposed.click()
    until(app, lambda: not window.page.hosts[0].exposed and idle(window))


def test_settings(app, window):
    file = window.workspace.root / "workspace.yaml"
    file.write_text(file.read_text() + "# bleibt\nretention_days: 30\n")
    window.workspace = workspace.load(window.workspace.root)
    dialog = SettingsDialog(window.workspace)
    assert dialog.ok.isEnabled()
    yellow, red = dialog.limits["disk_percent"]
    red.setText("70")
    assert not dialog.ok.isEnabled() and "Disk space" in dialog.problem.text()
    red.setText("viel")
    assert not dialog.ok.isEnabled()
    red.setText("97")
    dialog.limits["backup_hours"][1].setText("")
    dialog.interval.setValue(5)
    assert dialog.ok.isEnabled()
    window.save_settings(dialog.settings())
    until(app, lambda: window.workspace.config.interval_minutes == 5)
    assert window._minutes_left <= 5
    text = file.read_text()
    assert "# bleibt" in text and "retention_days: 30" in text
    limits = window.page.thresholds
    assert (limits.disk_percent.yellow, limits.disk_percent.red) == (80, 97)
    assert limits.backup_hours.red is None
    assert "memory_percent" not in text, "defaults are not written"

    dialog = SettingsDialog(window.workspace)
    dialog._restore()
    window.save_settings(dialog.settings())
    until(app, lambda: window.page.thresholds.disk_percent.red == 90)
    assert "thresholds" not in file.read_text()


def test_a_running_terminal_is_not_closed_without_asking(app, window, monkeypatch):
    window.show()
    monkeypatch.setattr(inventory, "ssh_command", lambda *_: ["cat"])
    asked = []
    window.page.confirm_closing = lambda count: asked.append(count)
    window.page.table.selectRow(0)
    window.page.details.terminal.click()
    until(app, lambda: window.page.running_terminals() == 1)
    assert window.page.tabs.currentIndex() == 6
    window.page.tabs.tabCloseRequested.emit(6)
    window._leave()
    window.close()
    assert asked == [1, 1, 1] and window.isVisible() and window.workspace
    window.page.confirm_closing = lambda count: True
    window._leave()
    assert window.page.running_terminals() == 0 and window.page.tabs.count() == 6
