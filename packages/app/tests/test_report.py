# SPDX-License-Identifier: GPL-3.0-only
"""The maintenance report as a page, and the dialog that shows and saves it."""

import base64
import datetime as dt
import json

import pytest
from helpers import Store, until
from hlidskjalf import report as pages
from hlidskjalf.window import MainWindow
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.report import build
from hlidskjalf_core.report.models import (
    Attention,
    Change,
    Report,
    Server,
    Summary,
    Unchecked,
    Vulnerability,
)
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import ReportDesign

NOW = dt.datetime(2026, 12, 15, 12, tzinfo=dt.UTC)
SECRET = "Kn4rz-blau!"
EVIL = '<script>alert("x")</script>'
# A 1×1 PNG.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


def sample(**more):
    change = Change(
        approval="a1",
        kind="update",
        place="web-1",
        what=Text("Packages updated: {count}", count=3),
        approved_by="anna",
        approved_at=NOW,
        production=True,
        started_at=NOW,
        finished_at=NOW,
        state="failed",
        reason=Text("{reason}", reason=EVIL),
        fixed=["CVE-2026-1"],
        node="k1",
        cluster="drei",
    )
    values = {
        "workspace": f"Kunde {EVIL}",
        "workspace_id": "id",
        "production": True,
        "period": build.days(dt.date(2026, 12, 1), dt.date(2026, 12, 31)),
        "created_at": NOW,
        "summary": Summary(
            servers=1,
            clusters=0,
            levels={"red": 1},
            changes={"failed": 1},
            fixed=0,
            confirmed=0,
            open={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
            exploited=1,
            unchecked=1,
        ),
        "done": [change],
        "open": [
            Vulnerability(
                id="CVE-2026-145930",
                severity="CRITICAL",
                exploited=True,
                fix="6.12.122-1",
                packages=["linux"],
                places=["web-1"],
                exposed=True,
            )
        ],
        "attention": [
            Attention(place="web-1", level="red", area="reboot", text=Text("{reason}", reason=EVIL))
        ],
        "unchecked": [
            Unchecked(
                place="web-1", area="disk_health", text=Text("Not part of the regular query.")
            )
        ],
        "servers": [
            Server(name="web-1", address="10.0.0.1", exposed=True, level="red", reachable=True)
        ],
        "clusters": [],
        "database_at": NOW,
    }
    return Report(**(values | more))


def test_everything_from_outside_is_escaped():
    page = pages.render(sample(), "en", ReportDesign(company=EVIL))
    assert "<script" not in page
    assert "&lt;script&gt;" in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert "http://" not in page and "https://" not in page


def test_the_language_is_chosen_for_the_report_not_the_app():
    english = pages.render(sample(), "en", ReportDesign())
    german = pages.render(sample(), "de", ReportDesign())
    assert "Maintenance report" in english and "Wartungsbericht" not in english
    assert "Wartungsbericht" in german and "Maintenance report" not in german
    assert "Node k1 in drei" in english and "Node k1 in drei" in german
    assert "PRODUKTIV" in german and "Nicht geprüft" in german
    assert 'lang="de"' in german
    assert "Zeitraum: 01.12.2026 bis 31.12.2026" in german
    assert "Period: 2026-12-01 to 2026-12-31" in english
    assert "web-1 (aus dem Internet erreichbar)" in german


def test_the_design_and_the_notes():
    logo = "data:image/png;base64," + base64.b64encode(PNG).decode()
    page = pages.render(sample(), "en", ReportDesign(company="ACME", color="#123456"), logo, "Hi")
    assert "#123456" in page and "ACME" in page and logo in page
    assert '<div class="notes">Hi</div>' in page
    assert "Notes" not in pages.render(sample(), "en", ReportDesign())


def test_long_lists_of_vulnerabilities_are_cut_and_say_so():
    many = [Vulnerability(id=f"CVE-2026-{n}", severity="LOW") for n in range(250)]
    page = pages.render(sample(open=many), "en", ReportDesign())
    assert "CVE-2026-99<" in page and "CVE-2026-100<" not in page
    assert "The 100 most urgent of 250. All of them are in the raw data (JSON)." in page


def test_an_empty_report_says_so():
    empty = sample(done=[], open=[], attention=[], unchecked=[], servers=[])
    page = pages.render(empty, "en", ReportDesign())
    assert "No changes in this period." in page
    assert "None known." in page and "Everything was checked." in page


@pytest.fixture
def opened(app, tmp_path):
    window = MainWindow(Registry(tmp_path / "data"), Store())
    window.create_workspace(tmp_path / "ws", "Beispiel", production=False)
    until(app, lambda: not window.background.busy)
    yield window
    window.close_workspace()


def test_the_dialog_shows_and_saves_three_files(app, opened, tmp_path):
    (opened.workspace.root / "logo.png").write_bytes(PNG)
    (opened.workspace.root / "workspace.yaml").write_text(
        (opened.workspace.root / "workspace.yaml").read_text()
        + "report:\n  company: ACME\n  logo: logo.png\n"
    )
    opened.reload()
    until(app, lambda: opened.workspace.config.report.company == "ACME")
    opened.secrets.set(opened.workspace.id, "sudo", SECRET)
    with opened.registry.database(opened.workspace) as database:
        database.add_job("j", "web-1", NOW, {"action": "update"}, "a1")
        result = {"state": "done", "reason": "", "exit_code": 0, "output": f"password: {SECRET}"}
        database.finish_job("j", NOW, result)
    dialog = opened.ask_report()
    shown, saved = [], []
    dialog.shown.connect(lambda: shown.append(1))
    dialog.saved.connect(saved.append)
    until(app, lambda: shown)
    assert dialog.save.isEnabled()
    html = dialog.file.read_text()
    assert "ACME" in html and "data:image/png;base64," in html
    dialog.notes.setPlainText("Alles ruhig.")
    dialog.save_to(tmp_path / "out" / "bericht")
    (tmp_path / "out").mkdir(exist_ok=True)
    until(app, lambda: saved or dialog.problem.text().startswith("The report could not"))
    if not saved:  # the folder did not exist yet
        dialog.save_to(tmp_path / "out" / "bericht")
        until(app, lambda: saved, seconds=60)
    pdf, page, raw = saved[0]
    assert pdf.name == "bericht.pdf" and pdf.read_bytes().startswith(b"%PDF")
    assert "Alles ruhig." in page.read_text()
    assert json.loads(raw.read_text())["workspace"] == "Beispiel"
    assert raw.stat().st_mode & 0o077 == 0
    assert not any(SECRET in path.read_bytes().decode("latin-1") for path in saved[0])
    dialog.close()


def test_a_logo_outside_the_workspace_is_refused(app, opened, tmp_path):
    (tmp_path / "elsewhere.png").write_bytes(PNG)
    path = opened.workspace.root / "workspace.yaml"
    path.write_text(path.read_text() + "report:\n  logo: ../elsewhere.png\n")
    opened.reload()
    until(app, lambda: opened.workspace.config.report.logo)
    dialog = opened.ask_report()
    failed = []
    dialog.failed.connect(failed.append)
    until(app, lambda: failed)
    assert "must be inside the workspace folder" in failed[0]
    assert not dialog.save.isEnabled()
    dialog.close()


def test_the_end_must_not_be_before_the_start(app, opened):
    dialog = opened.ask_report()
    until(app, lambda: dialog.make.isEnabled())
    dialog.end.setDate(dialog.start.date().addDays(-1))
    dialog.make_report()
    assert dialog.problem.text() == "The end of the period is before its start."
    dialog.close()
