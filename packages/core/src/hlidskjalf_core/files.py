# SPDX-License-Identifier: Apache-2.0
"""Reading and writing the text files the user also edits by hand."""

from __future__ import annotations

import io
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from ruamel.yaml.util import load_yaml_guess_indent

from hlidskjalf_core.errors import WorkspaceError


def write_atomic(path: Path, text: str, *, mode: int = 0o644) -> None:
    """Replace a file in one step. Follows symlinks and keeps existing permissions."""
    target = path.resolve()
    if target.exists():
        mode = target.stat().st_mode & 0o777
    handle, name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        temporary.replace(target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _yaml(text: str = "") -> YAML:
    """A round-trip parser that writes with the indentation the text already uses."""
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.width = 4096
    nested = re.search(r"^[^\s#][^\n]*:[^\n]*\n(?:[ ]*(?:#[^\n]*)?\n)*( +)[^\s#-]", text, re.M)
    yaml.map_indent = len(nested.group(1)) if nested else 2
    sequence, offset = (load_yaml_guess_indent(text)[1:]) if text.strip() else (None, None)
    yaml.sequence_indent = sequence or 4
    yaml.sequence_dash_offset = offset if offset is not None else 2
    return yaml


class YamlFile:
    """A YAML file that keeps comments, order and quotes across a save."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            text = path.read_text(encoding="utf-8")
            self._parser = _yaml(text)
            self.data: Any = self._parser.load(text)
        except FileNotFoundError as exc:
            raise WorkspaceError("{path} does not exist.", path=path) from exc
        except (OSError, UnicodeDecodeError) as exc:
            raise WorkspaceError("{path} cannot be read: {reason}", path=path, reason=exc) from exc
        except YAMLError as exc:
            raise WorkspaceError(
                "{path} is not valid YAML: {reason}", path=path, reason=exc
            ) from exc

    def save(self) -> None:
        buffer = io.StringIO()
        self._parser.dump(self.data, buffer)
        try:
            write_atomic(self.path, buffer.getvalue())
        except OSError as exc:
            raise WorkspaceError(
                "{path} cannot be written: {reason}", path=self.path, reason=exc
            ) from exc
