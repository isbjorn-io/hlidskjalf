# SPDX-License-Identifier: GPL-3.0-only
import ast
import string
from pathlib import Path

import hlidskjalf
import hlidskjalf_core
import pytest
from hlidskjalf import i18n
from hlidskjalf.german import GERMAN
from hlidskjalf_core import errors
from PySide6.QtCore import QLocale

ERRORS = {name for name in vars(errors) if isinstance(getattr(errors, name), type)}


def texts_in_the_code() -> set[str]:
    found = set()
    for package in (hlidskjalf, hlidskjalf_core):
        for path in Path(package.__file__).parent.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in ERRORS | {"tr", "Gap", "Text"}
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                ):
                    found.add(node.args[0].value)
    return found


def test_german_is_complete_and_has_no_leftovers():
    texts = texts_in_the_code()
    assert len(texts) > 50
    assert sorted(texts - set(GERMAN)) == []
    assert sorted(set(GERMAN) - texts) == []


@pytest.mark.parametrize("text", GERMAN)
def test_placeholders_match(text):
    def names(template):
        return sorted(name for _, name, _, _ in string.Formatter().parse(template) if name)

    assert names(text) == names(GERMAN[text])


def test_language_follows_the_system(app):
    try:
        i18n.install(app, QLocale("de_AT"))
        assert i18n.tr("Servers: {count}", count=3) == "Server: 3"
        assert i18n.explain(errors.WorkspaceError("{path} is not empty.", path="/x")) == (
            "/x ist nicht leer."
        )
    finally:
        i18n.install(app, QLocale("fr_FR"))
    assert i18n.tr("Open") == "Open"
