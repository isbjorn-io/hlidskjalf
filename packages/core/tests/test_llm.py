# SPDX-License-Identifier: Apache-2.0
"""The LLM: allowed addresses, a fake OpenAI-compatible server, filtering and the protocol."""

import datetime as dt
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from hlidskjalf_core import credentials
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.errors import LlmError
from hlidskjalf_core.llm import address, ask
from hlidskjalf_core.llm.client import Client
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import LlmSettings

SUDO = "Kn4rz-blau!"
REGISTRY = "reg1stry-Geheim"
TOKEN = "sk-local-0123456789"


class Store(dict):
    def get(self, workspace_id, name):
        return super().get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self[workspace_id, name] = value

    def delete(self, workspace_id, name):
        self.pop((workspace_id, name), None)

    def names(self, workspace_id):
        return {name for owner, name in self if owner == workspace_id}


class Fake:
    """Answers like Ollama's OpenAI API and keeps what it was sent."""

    def __init__(self):
        self.requests, self.status, self.delay, self.listing = [], 200, 0.0, True
        self.answer = "<think>Hm.</think>\nThe vulnerability lets attackers read memory."
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _reply(self, data):
                time.sleep(fake.delay)
                body = json.dumps(data).encode()
                self.send_response(fake.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                fake.requests.append((self.path, dict(self.headers), None))
                if not fake.listing:
                    self.send_error(404)
                    return
                self._reply({"data": [{"id": "qwen3:4b"}, {"id": "llama3.2:1b"}]})

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(length))
                fake.requests.append((self.path, dict(self.headers), body))
                message = {"role": "assistant", "content": fake.answer}
                self._reply({"model": body["model"], "choices": [{"message": message}]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def sent(self):
        return json.dumps([body for _, _, body in self.requests if body], ensure_ascii=False)


@pytest.fixture
def fake():
    server = Fake()
    yield server
    server.server.shutdown()


@pytest.fixture
def database(tmp_path):
    with Database(tmp_path / "test.sqlite") as database:
        yield database


@pytest.fixture
def setup(workspace, fake):
    store = Store()
    settings = LlmSettings(enabled=True, url=fake.url + "/", model="qwen3:4b", timeout_seconds=5)
    found = workspaces.save_settings(workspace, llm=settings)
    found = credentials.save(found, store, "sudo:all", SUDO)
    login = credentials.login_value("ci", REGISTRY)
    found = credentials.save(found, store, credentials.registry_entry("ghcr.io"), login)
    found = credentials.save(found, store, credentials.LLM, TOKEN)
    return found, store


@pytest.mark.parametrize(
    ("url", "problem"),
    [
        ("http://8.8.8.8:11434/v1", "Use https:// for it"),
        ("ftp://localhost/v1", "must start with http"),
        ("http://user:pw@localhost/v1", "must not contain a login"),
        ("localhost:11434", "must start with http"),
    ],
)
def test_addresses_that_are_refused(url, problem):
    with pytest.raises(LlmError, match=problem):
        address.check(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:11434/v1",
        "http://127.0.0.1:8080/v1/",
        "http://10.20.30.40:11434/v1",
        "http://[::1]:11434/v1",
        "https://llm.example.org/v1",
        "https://api.openai.com/v1",
        "https://api.anthropic.com/v1",
        "https://api.mistral.ai/v1",
        "https://generativelanguage.googleapis.com/v1beta/openai",
    ],
)
def test_addresses_that_are_allowed(url):
    assert address.check(url) == url.rstrip("/")


def test_the_settings_are_kept_short_in_the_file(workspace):
    changed = workspaces.save_settings(workspace, llm=LlmSettings(enabled=True, url="http://x/v1"))
    text = (workspace.root / "workspace.yaml").read_text()
    assert "llm:" in text and "timeout_seconds" not in text
    assert changed.config.llm.enabled
    back = workspaces.save_settings(changed, llm=LlmSettings())
    assert "llm:" not in (workspace.root / "workspace.yaml").read_text()
    assert not back.config.llm.enabled


def test_the_connection_test_lists_models_and_asks_once(fake):
    settings = LlmSettings(url=fake.url, model="qwen3:4b")
    result = ask.test(settings, TOKEN)
    assert result.template == "The LLM answered in {seconds} seconds with {model}."
    assert [path for path, _, _ in fake.requests] == ["/v1/models", "/v1/chat/completions"]
    assert fake.requests[0][1]["Authorization"] == f"Bearer {TOKEN}"
    with pytest.raises(LlmError, match="does not offer the model mistral"):
        ask.test(settings.model_copy(update={"model": "mistral"}), None)
    assert "Authorization" not in fake.requests[-1][1]


def test_a_service_without_a_list_of_models_is_only_asked(fake):
    fake.listing = False
    settings = LlmSettings(url=fake.url, model="claude-haiku-5-5")
    assert ask.test(settings, TOKEN).template.startswith("The LLM answered in")
    body = fake.requests[-1][2]
    assert body["model"] == "claude-haiku-5-5" and "temperature" not in body


def test_the_test_says_when_requests_leave_the_network(fake, monkeypatch):
    monkeypatch.setattr(ask, "private", lambda host: False)
    result = ask.test(LlmSettings(url=fake.url, model="qwen3:4b"), None)
    assert "Requests leave this computer and the private network" in result.template
    assert result.params["host"] == "127.0.0.1"


def test_credentials_never_reach_the_llm(setup, fake, database):
    workspace, store = setup
    text = (
        f"apt said: sudo password {SUDO} rejected; login ci:{REGISTRY}@ghcr.io; "
        "token=abc123def456; -----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n"
        "-----END OPENSSH PRIVATE KEY-----"
    )
    answer = ask.ask(workspace, database, store, "update", [{"role": "user", "content": text}])
    assert answer == "The vulnerability lets attackers read memory."
    sent = fake.sent()
    for secret in (SUDO, REGISTRY, TOKEN, "abc123def456", "xyz"):
        assert secret not in sent
    assert "apt said" in sent and "•••" in sent
    assert fake.requests[-1][1]["Authorization"] == f"Bearer {TOKEN}"


def test_every_request_is_recorded_without_its_texts(setup, fake, database):
    workspace, store = setup
    ask.ask(workspace, database, store, "cve", [{"role": "user", "content": "CVE-2026-1?"}])
    fake.status = 500
    with pytest.raises(LlmError, match="answered with an error: 500"):
        ask.ask(workspace, database, store, "report", [{"role": "user", "content": "Draft"}])
    failed, answered = database.llm_requests()
    assert answered["task"] == "cve" and answered["outcome"] == "answered"
    assert answered["sent"] == len("CVE-2026-1?") and answered["received"] > 0
    assert answered["address"] == fake.url and answered["model"] == "qwen3:4b"
    assert failed["task"] == "report" and failed["outcome"] == "failed"
    assert "500" in failed["problem"] and failed["received"] == 0
    stored = json.dumps(database.llm_requests(), default=str)
    assert "CVE-2026-1?" not in stored and "read memory" not in stored


def test_nothing_is_sent_while_switched_off(workspace, fake, database):
    off = workspaces.save_settings(workspace, llm=LlmSettings(url=fake.url, model="qwen3:4b"))
    with pytest.raises(LlmError, match="No LLM is switched on"):
        ask.ask(off, database, Store(), "cve", [{"role": "user", "content": "x"}])
    assert fake.requests == [] and database.llm_requests() == []


def test_a_slow_llm_ends_with_a_clear_message(fake):
    fake.delay = 1.0
    with pytest.raises(LlmError, match="did not answer within 0 seconds"):
        Client(fake.url, None, 0.3).chat("qwen3:4b", [{"role": "user", "content": "x"}])


def test_no_answer_at_all(fake):
    fake.server.shutdown()
    fake.server.server_close()
    with pytest.raises(LlmError, match="not reachable"):
        Client(fake.url, None, 2).models()


def test_a_proxy_in_the_environment_is_not_used(fake, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    assert Client(fake.url, None, 5).models() == ["llama3.2:1b", "qwen3:4b"]


def test_old_requests_expire(database):
    old = dt.datetime.now(dt.UTC) - dt.timedelta(days=400)
    entry = {"task": "cve", "address": "a", "model": "m", "sent": 1, "received": 1}
    database.add_llm_request(old, **entry, seconds=1.0, outcome="answered", problem="")
    database.add_llm_request(
        dt.datetime.now(dt.UTC), **entry, seconds=1.0, outcome="answered", problem=""
    )
    database.purge(365)
    assert len(database.llm_requests()) == 1
