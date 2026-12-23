# SPDX-License-Identifier: GPL-3.0-only
import base64
import sys
import time

import pytest
from helpers import until
from hlidskjalf import session as sessions
from hlidskjalf.session import Session
from PySide6.QtGui import QGuiApplication


@pytest.fixture
def start(app, tmp_path):
    started = []

    def run(*command, draw=True):
        session = Session(list(command), tmp_path)
        session.seen = b""

        def show(encoded):
            data = base64.b64decode(encoded)
            session.seen += data
            if draw:
                session.acknowledge(len(data))

        session.output.connect(show)
        session.ready(100, 30)
        started.append(session)
        return session

    yield run
    for session in started:
        session.stop()


def test_the_program_gets_a_real_terminal(app, start, tmp_path):
    session = start("sh", "-c", "tty; stty size; pwd; read x </dev/tty; echo got $x ö; exit 3")
    until(app, lambda: b"30 100" in session.seen and str(tmp_path).encode() in session.seen)
    session.resize(120, 40)
    session.send("hällo\r")
    until(app, lambda: not session.running)
    text = session.seen.decode()
    assert "/dev/pts/" in text and "got hällo ö" in text
    assert "The connection is closed" in text
    session.send("x")
    assert not session.running
    session.send("\r")
    assert session.running, "Enter connects again"


def test_exit_without_error_logs_out(app, start):
    session = start("sh", "-c", "echo bye; exit 0")
    ended = []
    session.logged_out.connect(lambda: ended.append(True))
    until(app, lambda: ended)
    assert b"bye" in session.seen and b"connection is closed" not in session.seen


def test_logout_closes_the_tab(app, tmp_path):
    from hlidskjalf.pages import WorkspacePage
    from hlidskjalf.terminal import TerminalView

    page = WorkspacePage()
    before = page.tabs.count()
    view = TerminalView(["sh", "-c", "sleep 1; exit 0"], tmp_path)
    page.add_terminal("web1", view)
    assert page.tabs.count() == before + 1
    until(app, lambda: page.tabs.count() == before, seconds=30)
    failed = TerminalView(["sh", "-c", "sleep 1; exit 255"], tmp_path)
    states = []
    failed.session.running_changed.connect(states.append)
    page.add_terminal("web2", failed)
    until(app, lambda: states == [True, False], seconds=30)
    for _ in range(20):
        app.processEvents()
    assert page.tabs.indexOf(failed) >= 0, "the error stays readable"
    page.close_terminals()


def test_much_output_waits_until_it_is_drawn(app, start, monkeypatch):
    monkeypatch.setattr(sessions, "UNDRAWN", 200_000)
    code = "import sys; sys.stdout.write('x' * 2_000_000 + 'END')"
    session = start(sys.executable, "-c", code, draw=False)
    until(app, lambda: len(session.seen) >= 200_000)
    for _ in range(50):
        app.processEvents()
    assert len(session.seen) < 400_000
    session.output.connect(lambda encoded: session.acknowledge(len(base64.b64decode(encoded))))
    session.acknowledge(len(session.seen))
    until(app, lambda: not session.running)
    assert session.seen.count(b"x") == 2_000_000 and b"END" in session.seen


def test_long_input_arrives_completely(app, start):
    code = "import sys, tty; tty.setraw(0); print(len(sys.stdin.buffer.read(300_000)), 'bytes')"
    session = start(sys.executable, "-c", code + "; sys.stdout.flush()")
    until(app, lambda: session.running)
    app.processEvents()
    time.sleep(0.3)  # until the program reads without line editing
    session.send("y" * 300_000)
    until(app, lambda: b"300000 bytes" in session.seen)


def test_closing_hangs_up(app, start):
    session = start("sh", "-c", "echo ready; exec sleep 1000")
    until(app, lambda: b"ready" in session.seen)
    process = session._process
    session.stop()
    assert process.wait(timeout=5) == -1 and not session.running


def test_a_missing_program_is_reported(app, start):
    session = start("gibt-es-nicht")
    until(app, lambda: not session.running)
    assert b"gibt-es-nicht" in session.seen


def test_the_page_draws_types_and_copies(app, tmp_path):
    from hlidskjalf.terminal import TerminalView

    view = TerminalView(
        ["sh", "-c", "printf 'Gr\\303\\274n'; read x; echo =$x=; sleep 100"], tmp_path
    )
    view.resize(800, 400)
    view.show()

    def script(code):
        answer = []
        view.page.runJavaScript(code, 0, answer.append)
        until(app, lambda: answer)
        return answer[0]

    lines = (
        "[0,1].map(n => window.terminal.buffer.active.getLine(n).translateToString(true)).join('|')"
    )
    until(app, lambda: view.session.running and script("!!window.terminal"))
    until(app, lambda: script(lines).startswith("Grün"))
    assert view.session._size[0] > 60, "the size follows the window"
    QGuiApplication.clipboard().setText("abc")
    view.session.paste()
    script("window.terminal.input('\\r')")
    until(app, lambda: "=abc=" in script(lines))
    script("window.terminal.selectAll()")
    view.session.copy_wanted.emit()
    until(app, lambda: "Grün" in QGuiApplication.clipboard().text())

    before = view.page.url()
    script("location.href = 'https://example.org/'")
    for _ in range(100):
        app.processEvents()
    assert view.page.url() == before, "the page never leads anywhere else"
    view.shut_down()
    assert not view.session.running
