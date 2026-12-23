# SPDX-License-Identifier: GPL-3.0-only
"""Settings for the LLM, the connection test, its token, and the drafts it writes."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from helpers import Store, until
from hlidskjalf.dialogs import CredentialsDialog, SettingsDialog
from hlidskjalf.drafts import DraftDialog
from hlidskjalf.window import MainWindow
from hlidskjalf_core.cve.models import Finding
from hlidskjalf_core.cve.overview import Entry
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.workspace import LlmSettings

TOKEN = "sk-local-0123456789"


@pytest.fixture
def fake():
    """An OpenAI-compatible server that offers one model and remembers the headers."""
    seen, bodies = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _reply(self, data):
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            seen.append(dict(self.headers))
            self._reply({"data": [{"id": "qwen3:4b"}]})

        def do_POST(self):
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            seen.append(dict(self.headers))
            answer = {"role": "assistant", "content": server.answer}
            self._reply({"model": "qwen3:4b", "choices": [{"message": answer}]})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = f"http://127.0.0.1:{server.server_port}/v1"
    server.seen, server.bodies, server.answer = seen, bodies, "OK"
    yield server
    server.shutdown()


@pytest.fixture
def opened(app, tmp_path):
    window = MainWindow(Registry(tmp_path / "data"), Store())
    window.create_workspace(tmp_path / "ws", "Beispiel", production=False)
    until(app, lambda: not window.background.busy)
    yield window
    window.close_workspace()


def test_the_llm_is_off_until_it_has_an_address_and_a_model(app, opened):
    dialog = SettingsDialog(opened.workspace)
    assert not dialog.llm_enabled.isChecked() and dialog.ok.isEnabled()
    dialog.llm_enabled.setChecked(True)
    assert not dialog.ok.isEnabled()
    assert dialog.problem.text() == "The LLM needs an address and a model."
    dialog.llm_url.setText("localhost:11434")
    dialog.llm_model.setText("qwen3:4b")
    assert dialog.problem.text() == "The address of the LLM must start with http:// or https://."
    dialog.llm_url.setText("http://localhost:11434/v1")
    assert dialog.ok.isEnabled()
    opened.save_settings(dialog.settings())
    until(app, lambda: opened.workspace.config.llm.enabled)
    text = (opened.workspace.root / "workspace.yaml").read_text()
    assert "url: http://localhost:11434/v1" in text and "timeout_seconds" not in text
    again = SettingsDialog(opened.workspace)
    assert again.llm_enabled.isChecked() and again.llm_model.text() == "qwen3:4b"


def test_the_connection_test_uses_the_token_from_the_keyring(app, opened, fake):
    opened.save_credential("llm", TOKEN)
    until(app, lambda: "llm" in opened.workspace.config.secrets)
    dialog = SettingsDialog(opened.workspace)
    dialog.llm_url.setText(fake.url)
    dialog.llm_model.setText("qwen3:4b")
    opened.test_llm(dialog, dialog.llm_settings())
    assert not dialog.llm_test.isEnabled()
    until(app, lambda: dialog.llm_test.isEnabled())
    assert dialog.llm_result.text().startswith("The LLM answered in")
    assert fake.seen[0]["Authorization"] == f"Bearer {TOKEN}"
    assert opened.workspace.config.llm.url == "", "testing saves nothing"

    dialog.llm_model.setText("mistral")
    opened.test_llm(dialog, dialog.llm_settings())
    until(app, lambda: dialog.llm_test.isEnabled())
    assert "does not offer the model mistral" in dialog.llm_result.text()
    assert "a40000" in dialog.llm_result.styleSheet()


def test_plain_http_into_the_internet_is_refused_without_a_request(app, opened):
    dialog = SettingsDialog(opened.workspace)
    dialog.llm_url.setText("http://8.8.8.8/v1")
    dialog.llm_model.setText("gpt")
    opened.test_llm(dialog, dialog.llm_settings())
    until(app, lambda: dialog.llm_test.isEnabled())
    assert "8.8.8.8 is not on this computer or in a private network" in dialog.llm_result.text()


def test_the_test_says_where_requests_go(app, opened, fake, monkeypatch):
    from hlidskjalf_core.llm import ask

    monkeypatch.setattr(ask, "private", lambda host: False)
    dialog = SettingsDialog(opened.workspace)
    dialog.llm_url.setText(fake.url)
    dialog.llm_model.setText("qwen3:4b")
    opened.test_llm(dialog, dialog.llm_settings())
    until(app, lambda: dialog.llm_test.isEnabled())
    assert "leave this computer and the private network for 127.0.0.1" in dialog.llm_result.text()


def test_the_llm_token_has_one_entry_without_scope(app):
    dialog = CredentialsDialog([])
    dialog.show()
    saved = []
    dialog.save_requested.connect(lambda *found: saved.append(found))
    dialog.kind.setCurrentIndex(dialog.kind.findData("llm"))
    assert not dialog.scope.isVisible() and not dialog.registry.isVisible()
    assert dialog.form.labelForField(dialog.password).text() == "Token:"
    dialog.password.setText(TOKEN)
    dialog.save.click()
    assert saved == [("llm", TOKEN)]
    dialog.show_entries(["llm"], [])
    assert dialog.list.item(0).text() == "LLM token"
    dialog.hide()


# --- drafts --------------------------------------------------------------------------


@pytest.fixture
def switched_on(app, opened, fake):
    from hlidskjalf_core import workspace

    llm = LlmSettings(enabled=True, url=fake.url, model="qwen3:4b")
    opened.workspace = workspace.save_settings(opened.workspace, llm=llm)
    opened._show_workspace()
    return opened


def drafted(app, dialog):
    until(app, lambda: dialog.text.isVisible() or "#a40000" in dialog.note.styleSheet())
    return dialog.text.toPlainText()


def test_the_buttons_for_drafts_only_show_with_an_llm(app, opened, fake):
    cves, protocol = opened.page.cves, opened.page.protocol
    assert cves.explain.isHidden() and protocol.classify.isHidden()
    cves.set_llm(True)
    protocol.set_llm(True)
    assert not cves.explain.isHidden() and not cves.explain.isEnabled(), "nothing chosen"
    assert not protocol.classify.isHidden() and not protocol.classify.isEnabled()


def test_a_vulnerability_is_explained_without_names(app, switched_on, fake):
    found = Finding(id="CVE-2026-145930", package="openssl", installed="3.0.1", fixed="3.0.2")
    fake.answer = "<think>long</think>It lets attackers read memory."
    dialog = switched_on.explain_cve(Entry(found, [("web-1.kunde.example", found)]))
    assert dialog.windowTitle() == "CVE-2026-145930"
    assert drafted(app, dialog) == "It lets attackers read memory."
    assert "qwen3:4b" in dialog.note.text() and dialog.take.isHidden()
    assert dialog.text.isReadOnly()
    sent = json.dumps(fake.bodies[-1])
    assert "CVE-2026-145930" in sent and "web-1" not in sent and "kunde" not in sent
    with switched_on.registry.database(switched_on.workspace) as database:
        assert database.llm_requests()[0]["task"] == "cve"
    dialog.close()


def test_a_failure_is_classified_from_its_output(app, switched_on, fake):
    fake.answer = "Category: lock\nAnother apt holds the lock."
    server = SimpleNamespace(
        host="web-1",
        state="failed",
        reason="exit code 100",
        output=lambda _: "fatal: [web-1]: E: Could not get lock /var/lib/dpkg/lock",
    )
    switched_on.page.hosts = [Host("web-1", address="10.9.8.7")]
    switched_on.classify_failure(server)
    until(app, lambda: [w for w in app.topLevelWidgets() if isinstance(w, DraftDialog)])
    (dialog,) = [w for w in app.topLevelWidgets() if isinstance(w, DraftDialog)]
    text = drafted(app, dialog)
    assert text.startswith("Category: Package manager busy or locked")
    assert "Another apt holds the lock." in text
    sent = fake.bodies[-1]["messages"][1]["content"]
    assert "Could not get lock" in sent and "web-1" not in sent and "<server>" in sent
    dialog.close()


def test_a_failed_request_is_shown_and_changes_nothing(app, switched_on, fake):
    fake.server_close()
    found = Finding(id="CVE-2026-1", package="bash", installed="5")
    dialog = switched_on.explain_cve(Entry(found, [("web-1", found)]))
    drafted(app, dialog)
    assert "not reachable" in dialog.note.text() and not dialog.copy.isEnabled()
    dialog.close()


def test_a_summary_for_the_report_is_only_used_when_taken_over(app, switched_on, fake):
    fake.answer = "Im November lief alles nach Plan."
    report = switched_on.ask_report()
    until(app, lambda: report.draft.isEnabled(), seconds=60)
    assert report.draft.isVisible()
    report.make.click()
    assert not report.draft.isEnabled(), "not while another period is worked out"
    until(app, lambda: report.draft.isEnabled(), seconds=60)
    report.notes.setPlainText("Eigene Notiz.")
    report.draft.click()
    (dialog,) = [w for w in app.topLevelWidgets() if isinstance(w, DraftDialog) and w.isVisible()]
    assert drafted(app, dialog) == "Im November lief alles nach Plan."
    assert report.notes.toPlainText() == "Eigene Notiz.", "a draft changes nothing by itself"
    assert "Beispiel" not in json.dumps(fake.bodies[-1])
    dialog.text.setPlainText("Im November lief fast alles nach Plan.")
    dialog.take.click()
    assert report.notes.toPlainText() == "Eigene Notiz.\n\nIm November lief fast alles nach Plan."
    report.close()
