# SPDX-License-Identifier: Apache-2.0
"""The core must stay free of Qt, Ansible and the app.

Qt would tie the library to a desktop. Ansible is GPLv3 and would break the
Apache 2.0 licence of this package, so it may only be started as a program.
"""

import ast
import re
import tomllib
from pathlib import Path

import hlidskjalf_core
import pytest

FORBIDDEN = {
    "PySide6",
    "PyQt5",
    "PyQt6",
    "shiboken6",
    "ansible",
    "ansible_collections",
    "hlidskjalf",
}
FORBIDDEN_DISTRIBUTIONS = re.compile(r"^(pyside|pyqt|shiboken|ansible(-core)?$|hlidskjalf$)")

PACKAGE = Path(hlidskjalf_core.__file__).parent
PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def forbidden_imports(source: str) -> set[str]:
    """Top-level names of all forbidden imports, including those inside functions."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names = [node.module or ""]
        elif (
            isinstance(node, ast.Call)
            and getattr(node.func, "attr", getattr(node.func, "id", ""))
            in {"import_module", "__import__"}
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ):
            names = [str(node.args[0].value)]
        found.update(name.split(".")[0] for name in names)
    return found & FORBIDDEN


def test_core_sources_have_no_forbidden_imports():
    sources = sorted(PACKAGE.rglob("*.py"))
    assert sources, f"no sources found below {PACKAGE}"
    offenders = {
        str(path.relative_to(PACKAGE)): sorted(found)
        for path in sources
        if (found := forbidden_imports(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}


def test_core_declares_no_forbidden_dependencies():
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    groups = [project["dependencies"], *project.get("optional-dependencies", {}).values()]
    names = [re.split(r"[^A-Za-z0-9._-]", dep)[0].lower() for group in groups for dep in group]
    assert [name for name in names if FORBIDDEN_DISTRIBUTIONS.match(name)] == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import PySide6.QtCore", {"PySide6"}),
        ("from ansible.parsing import vault", {"ansible"}),
        ("def f():\n    import ansible", {"ansible"}),
        ("import importlib\nimportlib.import_module('PySide6')", {"PySide6"}),
        ("from hlidskjalf.main import main", {"hlidskjalf"}),
        ("import hlidskjalf_core\nfrom . import ansible\nimport ansible_runner", set()),
    ],
)
def test_the_check_itself_works(source, expected):
    assert forbidden_imports(source) == expected
