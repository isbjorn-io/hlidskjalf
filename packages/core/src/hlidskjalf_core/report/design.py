# SPDX-License-Identifier: Apache-2.0
"""The logo of a report, read from the workspace folder."""

from __future__ import annotations

import base64

from hlidskjalf_core.errors import WorkspaceError
from hlidskjalf_core.workspace import Workspace

# Enough for any logo. A larger file is more likely a mistake.
LARGEST = 1024 * 1024
_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml"}


def logo(workspace: Workspace) -> str:
    """The logo as a data URL to embed, or empty without one."""
    name = workspace.config.report.logo
    if not name:
        return ""
    root = workspace.root.resolve()
    path = (root / name).expanduser().resolve()
    if not path.is_relative_to(root):
        raise WorkspaceError("The logo {path} must be inside the workspace folder.", path=name)
    kind = _TYPES.get(path.suffix.lower())
    if kind is None:
        raise WorkspaceError("The logo {path} must be a PNG, JPEG or SVG file.", path=name)
    try:
        if path.stat().st_size > LARGEST:
            raise WorkspaceError("The logo {path} is larger than 1 MB.", path=name)
        data = path.read_bytes()
    except OSError as exc:
        raise WorkspaceError(
            "The logo {path} cannot be read: {reason}", path=name, reason=exc.strerror
        ) from exc
    return f"data:{kind};base64,{base64.b64encode(data).decode()}"
