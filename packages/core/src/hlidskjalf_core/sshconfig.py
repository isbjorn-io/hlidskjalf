# SPDX-License-Identifier: Apache-2.0
"""Finding the host aliases in an OpenSSH client configuration.

Only the names are read here. Everything else is left to OpenSSH itself.
"""

from __future__ import annotations

import glob
import os
import re
import shlex
from pathlib import Path

MAX_INCLUDE_DEPTH = 16  # the same limit as OpenSSH


def default_path() -> Path:
    return Path.home() / ".ssh" / "config"


def aliases(path: Path | None = None) -> list[str]:
    """Concrete aliases in file order, without wildcards and negations."""
    path = path or default_path()
    found: dict[str, None] = {}
    _collect(path, path.parent, found, 0)
    return list(found)


def _collect(path: Path, base: Path, found: dict[str, None], depth: int) -> None:
    if depth > MAX_INCLUDE_DEPTH:
        return
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        match = re.match(r"\s*(host|include)(?:\s*=\s*|\s+)(.+)", line, re.I)
        if not match:
            continue
        try:
            values = shlex.split(match.group(2), comments=True)
        except ValueError:
            continue
        if match.group(1).lower() == "host":
            for value in values:
                if not re.search(r"[*?!]", value):
                    found.setdefault(value)
            continue
        for value in values:
            pattern = os.path.expanduser(value)
            if not os.path.isabs(pattern):
                pattern = str(base / pattern)
            for included in sorted(glob.glob(pattern)):
                _collect(Path(included), base, found, depth + 1)
