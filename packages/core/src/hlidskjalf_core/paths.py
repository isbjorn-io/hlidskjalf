# SPDX-License-Identifier: Apache-2.0
"""Where local data lives, following the XDG base directory specification."""

import os
from pathlib import Path


def data_dir() -> Path:
    configured = os.environ.get("XDG_DATA_HOME", "")
    # The specification says relative values must be ignored.
    base = Path(configured) if os.path.isabs(configured) else Path.home() / ".local" / "share"
    return base / "hlidskjalf"
