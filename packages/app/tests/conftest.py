# SPDX-License-Identifier: GPL-3.0-only
import os

# Tests must neither need a display nor open windows on the developer's desktop.
os.environ["QT_QPA_PLATFORM"] = "offscreen"

import pytest
from hlidskjalf import i18n, window
from hlidskjalf_core import programs
from hlidskjalf_core.collect import runner
from hlidskjalf_core.secrets import SecretServiceStore
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication


def _no_keyring(_self):
    pytest.fail("a test tried to use the real keyring")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep tests away from the developer's workspaces, trash and language."""
    (tmp_path / "xdg").mkdir()
    monkeypatch.setattr(i18n, "_catalog", {})
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    # The developer's own keyring is out of bounds, even by accident.
    monkeypatch.setattr(SecretServiceStore, "_collection", _no_keyring)
    # Opening a workspace queries its servers. Tests never contact any.
    monkeypatch.setattr(runner, "collect", lambda *_, **__: None)
    # Nor any cluster, and the developer's kubeconfig is not even read.
    find = programs.find
    monkeypatch.setattr(programs, "find", lambda name: None if name == "kubectl" else find(name))
    monkeypatch.setattr(window, "default_kubeconfig", lambda: "")


@pytest.fixture
def app():
    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts)  # as in main()
    return QApplication.instance() or QApplication(["test"])
