# SPDX-License-Identifier: GPL-3.0-only
"""Settings for the LLM, the connection test and its token."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from helpers import Store, until
from hlidskjalf.dialogs import CredentialsDialog, SettingsDialog
from hlidskjalf.window import MainWindow
from hlidskjalf_core.registry import Registry

TOKEN = "sk-local-0123456789"


@pytest.fixture
def fake():
    """An OpenAI-compatible server that offers one model and remembers the headers."""
    seen = []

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
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(dict(self.headers))
            answer = {"role": "assistant", "content": "OK"}
            self._reply({"model": "qwen3:4b", "choices": [{"message": answer}]})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = f"http://127.0.0.1:{server.server_port}/v1"
    server.seen = seen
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
