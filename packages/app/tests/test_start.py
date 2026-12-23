# SPDX-License-Identifier: GPL-3.0-only
import signal
import subprocess
import sys

import pytest
from hlidskjalf import __version__
from hlidskjalf.main import main
from hlidskjalf.window import MainWindow
from PySide6.QtCore import QTimer


@pytest.fixture
def keep_sigint():
    previous = signal.getsignal(signal.SIGINT)
    yield
    signal.signal(signal.SIGINT, previous)


def test_main_shows_the_window_and_exits_when_it_is_closed(app, keep_sigint):
    seen = []

    def inspect_and_close():
        windows = [w for w in app.topLevelWidgets() if isinstance(w, MainWindow) and w.isVisible()]
        seen.extend((w.isVisible(), w.windowTitle()) for w in windows)
        for window in windows:
            window.close()
        if not windows:
            app.exit(1)

    QTimer.singleShot(0, inspect_and_close)
    assert main([]) == 0
    assert seen == [(True, "Hlidskjalf")]


def test_version_does_not_load_qt():
    code = (
        "import sys\n"
        "from hlidskjalf.main import main\n"
        "try:\n    main(['--version'])\n"
        "except SystemExit as exc:\n    assert exc.code == 0\n"
        "assert not any(name.startswith('PySide6') for name in sys.modules)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"Hlidskjalf {__version__}"


def test_web_engine_without_graphics_card_unless_chosen():
    from hlidskjalf.main import web_engine_flags

    environ = {}
    web_engine_flags(environ)
    assert environ == {"QTWEBENGINE_CHROMIUM_FLAGS": "--disable-gpu"}
    own = {"QTWEBENGINE_CHROMIUM_FLAGS": "--enable-gpu-rasterization"}
    web_engine_flags(own)
    assert own == {"QTWEBENGINE_CHROMIUM_FLAGS": "--enable-gpu-rasterization"}
