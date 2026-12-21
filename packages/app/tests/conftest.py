# SPDX-License-Identifier: GPL-3.0-only
import os

# Tests must neither need a display nor open windows on the developer's desktop.
os.environ["QT_QPA_PLATFORM"] = "offscreen"

import pytest
from hlidskjalf import i18n
from PySide6.QtWidgets import QApplication


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep tests away from the developer's workspaces, trash and language."""
    (tmp_path / "xdg").mkdir()
    monkeypatch.setattr(i18n, "_catalog", {})
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


@pytest.fixture
def app():
    return QApplication.instance() or QApplication(["test"])
