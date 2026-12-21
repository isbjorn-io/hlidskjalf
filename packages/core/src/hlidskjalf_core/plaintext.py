# SPDX-License-Identifier: Apache-2.0
"""Recognising credentials that must not end up in a workspace file.

This is a safety net based on names and typical patterns. It cannot find a
password stored under a harmless name.
"""

from __future__ import annotations

import re
from typing import Any

_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api_?key|access_?key|private_?key|credentials?)$", re.I
)
_VALUE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@{]+@",  # scheme://user:password@host
    re.I,
)
_VAULT = "__ansible_vault"


def without_secrets(value: Any, path: str = "") -> tuple[Any, list[str]]:
    """Return a copy without credentials, and the paths of everything left out."""
    if isinstance(value, dict):
        kept, dropped = {}, []
        for key, child in value.items():
            where = f"{path}.{key}" if path else str(key)
            if _is_secret(str(key), child):
                dropped.append(where)
                continue
            kept[key], inner = without_secrets(child, where)
            dropped += inner
        return kept, dropped
    if isinstance(value, list):
        items, dropped = [], []
        for index, child in enumerate(value):
            where = f"{path}[{index}]"
            if _is_secret("", child):
                dropped.append(where)
                continue
            item, inner = without_secrets(child, where)
            items.append(item)
            dropped += inner
        return items, dropped
    return value, []


def _is_secret(key: str, value: Any) -> bool:
    if isinstance(value, dict):
        return _VAULT in value
    if isinstance(value, str) and _VALUE.search(value):
        return True
    if value is None or value == "" or isinstance(value, bool) or not _KEY.search(key):
        return False
    # "{{ lookup(...) }}" only refers to a secret that is stored elsewhere.
    return not (isinstance(value, str) and re.fullmatch(r"\s*\{\{[^{}]*\}\}\s*", value))
