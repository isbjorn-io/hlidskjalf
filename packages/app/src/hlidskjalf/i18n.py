# SPDX-License-Identifier: GPL-3.0-only
"""Translations. The English text is the key, tests check that German is complete."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator

from hlidskjalf_core.errors import HlidError
from hlidskjalf_core.text import Text, sentences
from PySide6.QtCore import QCoreApplication, QLibraryInfo, QLocale, QTranslator

from hlidskjalf.german import GERMAN

_catalog: dict[str, str] = {}


def tr(text: str, **params: object) -> str:
    text = _catalog.get(text, text)
    for name, value in params.items():
        if isinstance(value, float):
            params[name] = QLocale().toString(value, "g", 6)
    return text.format(**params) if params else text


def say(text: Text) -> str:
    """A sentence from the core. It may contain further sentences."""
    params = {}
    for name, value in text.params.items():
        found = sentences(value)
        params[name] = value if found is None else "; ".join(say(entry) for entry in found)
    return tr(text.template, **params)


def explain(error: BaseException) -> str:
    if isinstance(error, HlidError):
        return say(Text(error.template, **error.params))
    return f"{type(error).__name__}: {error}"


@contextlib.contextmanager
def language(code: str) -> Iterator[None]:
    """Texts in another language than the app, for example for a report. Not thread-safe."""
    global _catalog
    before = _catalog
    _catalog = GERMAN if code == "de" else {}
    try:
        yield
    finally:
        _catalog = before


def current_language() -> str:
    return "de" if _catalog is GERMAN else "en"


def install(app: QCoreApplication, locale: QLocale | None = None) -> None:
    """German on German systems, English everywhere else."""
    global _catalog
    locale = locale or QLocale.system()
    german = locale.language() == QLocale.Language.German
    _catalog = GERMAN if german else {}
    if german:
        translator = QTranslator(app)  # Qt's own texts, such as "Cancel"
        folder = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
        if translator.load("qtbase_de", folder):
            app.installTranslator(translator)
